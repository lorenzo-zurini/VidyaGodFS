/* is3ex.c - the IS3EX format plugin, version 1 (vgplugin.h): InstallShield 3's compressed packages from Stirling
 * Technologies (_INST32I.EX_ on MechWarrior 2: Mercenaries' disc: the setup engine's programs), files PKWARE DCL
 * imploded. Over the segment engine (segrec.h); the streams are made again by PKWARE's implode (pkimp.h, dcl.h). It
 * reads no side inputs.
 *
 * THE FORMAT (little-endian; read from the real file). 2A AB 79 D8 00 01, 2 bytes, Stirling's copyright text up to
 * offset 78 (0x4E); u32 the file count n at 78; then per file u32 its stream's offset, u32 its stream's size, u32 its
 * size, 8 bytes, its name (u16 length, the bytes) and its stored name (u16 length, the bytes: "_ins0432._mp"); the
 * streams back to back from the first one's offset (right after the entries) to the file's end.
 *
 * CONTENT: every file exploded, in order. MEMBERS: every file by its name (sr_list's rules). SEGMENTS: the header and
 * entries RAW; each stream CODED (kind 3: arg = mode | dictionary bits << 8, the record the bytes after implode's output,
 * at most PKI_TAIL_MAX) when implode makes it again, else KEEP (the per-member fallback); a stream that does not explode
 * is STORED (its member is the stream's bytes).
 *
 * RECORD: layout IS3EX/1, segrec.h's with the magic "VGIS3X1\0" (no head). It never changes within this version.
 *
 * Recognised: the signature, 1 to 4096 files, every entry inside the file, the first stream right after the entries,
 * each beginning where the one before ends, the last ending at the file's end.
 *
 * VERSION 2 (arc-implode, 12-29: the no-fallback ruling of 12-28) reads the same packages and keeps every exact path of
 * version 1: the header and entries RAW, every stream PKWARE's implode makes again CODED (kind 3, the same arg, the same
 * tail of at most PKI_TAIL_MAX bytes after implode's output: layout). It keeps nothing SR_KEEP: a stream that explodes to
 * the size its entry states but that implode does not make again refuses the package (a plugin gap, named in the
 * refusal). A stream that does not explode, or explodes to another size than its entry states, is DAMAGED AS SHIPPED:
 * kept exactly as shipped, a member of its own named "<its name>.dcl" whose bytes are the stream's (SR_STORED). An
 * EMPTY file's stream (its header and end marker: too short for PKWARE's reader, which reads a byte ahead, so version 1
 * stored it) is an empty member made by the coded path when it is exactly implode's stream of no bytes. Every real
 * package in the library (73 records, 19 distinct packages) is made by version 1's coded path alone, every stream
 * exploding to its stated size, so version 2 decodes them alike. RECORD: layout IS3EX/2, segrec.h's with the magic
 * "VGIS3X2\0" (no head); its encoder refuses a record with a kept segment. record_kept: 0, UINT64_MAX when the record does
 * not read as version 2's. Seeking: each stream is a segment; a read inside one runs its implode from its start.
 */
#include "vgplugin.h"
#include "segrec.h"
#include "pkimp.h"

#include <stdlib.h>
#include <string.h>

#define WHO "is3ex"
#define NMAX 4096u
#define K_IMP SR_CODED

static uint32_t le16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t le32(const unsigned char *p) { return le16(p) | le16(p + 2) << 16; }

typedef struct zf { uint64_t at, n, size; char name[260]; size_t nn; } zf;
typedef struct dd { uint32_t n; zf *f; uint64_t data; } dd;

static void dd_free(dd *d) { free(d->f); memset(d, 0, sizeof *d); }

static int read_dd(const vg_reader *c, dd *d)
{
    memset(d, 0, sizeof *d);
    unsigned char h[82];
    if (c->size < 82 + 22 || sr_rd(c, 0, h, 82) != VG_OK || memcmp(h, "\x2a\xab\x79\xd8\x00\x01", 6) != 0) return VG_ERR;
    uint32_t n = le32(h + 78);
    if (n == 0 || n > NMAX) return VG_ERR;
    d->f = calloc(n, sizeof *d->f);
    if (!d->f) return VG_ERR;
    uint64_t p = 82;
    for (uint32_t i = 0; i < n; ++i) {
        unsigned char e[22], nm[2 + 256];
        if (sr_rd(c, p, e, 22) != VG_OK) goto bad;
        zf *f = &d->f[i];
        f->at = le32(e); f->n = le32(e + 4); f->size = le32(e + 8);
        uint32_t l1 = le16(e + 20);
        if (l1 == 0 || l1 > 255 || sr_rd(c, p + 22, nm, l1 + 2) != VG_OK) goto bad;
        memcpy(f->name, nm, l1); f->nn = l1;
        uint32_t l2 = le16(nm + l1);
        if (l2 > 255) goto bad;
        p += 22 + l1 + 2 + l2;
        if (p > c->size) goto bad;
    }
    uint64_t prev = p;
    for (uint32_t i = 0; i < n; ++i) {
        if (d->f[i].at != prev || d->f[i].n > c->size - prev || d->f[i].n > SR_MAX_SEG) goto bad;
        prev += d->f[i].n;
    }
    if (prev != c->size) goto bad;
    d->n = n;
    d->data = p;
    return VG_OK;
bad:
    dd_free(d);
    return VG_ERR;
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

static const sr_plugin SP = { WHO, { 'V', 'G', 'I', 'S', '3', 'X', '1', 0 }, 1, gen, g_new, g_free, g_check };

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

static int is3ex_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    dd d;
    if (read_dd(c, &d) != VG_OK) { sr_seterr(err, errlen, WHO ": not an InstallShield 3 compressed package"); return VG_ERR; }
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
typedef struct dst { sr_build *b; const vg_reader *c; pki *w; char *err; size_t errlen; } dst;
static int d_file(void *u, uint32_t i, const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, int exploded)
{
    (void)i;
    dst *D = u;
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

static int is3ex_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    dd d;
    if (err && errlen) err[0] = 0;
    if (read_dd(c, &d) != VG_OK) { sr_seterr(err, errlen, WHO ": not an InstallShield 3 compressed package"); return VG_ERR; }
    dst D = { sr_build_new(&SP, content, record, NULL, 0, err, errlen), c, pki_new(), err, errlen };
    int rc = VG_ERR;
    if (!D.b || !D.w) { if (D.b) sr_seterr(err, errlen, WHO ": out of memory"); goto done; }
    if (sr_raw(D.b, c, 0, d.data, err, errlen) != VG_OK) goto done;
    walk_cb k = { d_file, &D, 0 };
    if (walk(c, &d, &k, err, errlen) != VG_OK) goto done;
    rc = sr_finish(D.b, c->size, err, errlen);
done:
    sr_build_free(D.b);
    pki_free(D.w);
    dd_free(&d);
    return rc;
}

static int is3ex_recognise(const vg_reader *c)
{
    dd d;
    if (read_dd(c, &d) != VG_OK) return 0;
    dd_free(&d);
    return 1;
}

static uint64_t is3ex_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *is3ex_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int is3ex_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void is3ex_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t is3ex_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_is3ex = {
    VG_PLUGIN_ABI, "IS3EX", 1,
    "InstallShield 3 compressed package (Stirling's _INST32I.EX_): the files exploded, made again by PKWARE's implode",
    is3ex_recognise, is3ex_list, is3ex_decode, is3ex_encoded_size, is3ex_encoder_open, is3ex_encode, is3ex_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = is3ex_record_kept
};

/* ---- record_kept (vgplugin.h): the coded kind is PKWARE's implode, its record the bytes after the end marker (layout):
 * exact; SR_KEEP keeps its bytes ---- */
static uint64_t is3ex_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 1u, NULL); }

/* ==== version 2 (arc-implode, 12-29): no fallback; damaged streams kept as shipped ("<name>.dcl") ==================== */

static const sr_plugin SP2 = { WHO, { 'V', 'G', 'I', 'S', '3', 'X', '2', 0 }, 1, gen, g_new, g_free, g_check };

/* damaged as shipped: the stream does not explode, or explodes to another size than its entry states */
static int damaged(const zf *f, size_t dn, int exploded) { return !exploded || (uint64_t)dn != f->size; }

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

static int is3ex2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    dd d;
    if (read_dd(c, &d) != VG_OK) { sr_seterr(err, errlen, WHO ": not an InstallShield 3 compressed package"); return VG_ERR; }
    lst L = { sr_list_new(), &d, 0, err, errlen };
    int rc = VG_ERR;
    if (!L.l) { sr_seterr(err, errlen, WHO ": out of memory"); goto done; }
    walk_cb k = { l2_file, &L, 1 };
    if (walk(c, &d, &k, err, errlen) == VG_OK) rc = sr_list_emit(L.l, fn, user, err, errlen);
done:
    sr_list_free(L.l);
    dd_free(&d);
    return rc;
}

typedef struct dst2 { sr_build *b; const vg_reader *c; pki *w; char *err; size_t errlen; const dd *d; } dst2;
static int d2_file(void *u, uint32_t i, const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, int exploded)
{
    dst2 *D = u;
    const zf *f = &D->d->f[i];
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

static int is3ex2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    dd d;
    if (err && errlen) err[0] = 0;
    if (read_dd(c, &d) != VG_OK) { sr_seterr(err, errlen, WHO ": not an InstallShield 3 compressed package"); return VG_ERR; }
    dst2 D = { sr_build_new(&SP2, content, record, NULL, 0, err, errlen), c, pki_new(), err, errlen, &d };
    int rc = VG_ERR;
    if (!D.b || !D.w) { if (D.b) sr_seterr(err, errlen, WHO ": out of memory"); goto done; }
    if (sr_raw(D.b, c, 0, d.data, err, errlen) != VG_OK) goto done;
    walk_cb k = { d2_file, &D, 1 };
    if (walk(c, &d, &k, err, errlen) != VG_OK) goto done;
    rc = sr_finish(D.b, c->size, err, errlen);
done:
    sr_build_free(D.b);
    pki_free(D.w);
    dd_free(&d);
    return rc;
}

static uint64_t is3ex2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP2, content, record, err, errlen); }
static void *is3ex2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    sr_enc *e = sr_enc_open(&SP2, content, record, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, WHO ": an IS3EX/2 record keeps no bytes (it holds a kept segment)"); return NULL; }
    return e;
}

/* record_kept: RAW, STORED and kind 3 (implode's mode, dictionary size and tail) are layout and parameters; a record with
 * a kept segment does not read as version 2's (UINT64_MAX) */
static uint64_t is3ex2_record_kept(const vg_reader *record)
{
    sr_seg *s = NULL;
    uint64_t ns = 0;
    if (sr_record_segs(&SP2, record, &s, &ns) != VG_OK) return UINT64_MAX;
    for (uint64_t i = 0; i < ns; ++i) if (s[i].kind == SR_KEEP) { free(s); return UINT64_MAX; }
    free(s);
    return sr_record_kept(&SP2, record, 1u, NULL);
}

const vg_plugin vg_plugin_is3ex2 = {
    VG_PLUGIN_ABI, "IS3EX", 2,
    "InstallShield 3 compressed package (Stirling's _INST32I.EX_): the files exploded, made again by PKWARE's implode; damaged streams kept as shipped; no fallback",
    is3ex_recognise, is3ex2_list, is3ex2_decode, is3ex2_encoded_size, is3ex2_encoder_open, is3ex_encode, is3ex_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = is3ex2_record_kept
};
