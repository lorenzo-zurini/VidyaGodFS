/* dcldir.c - the DCLDIR format plugin, version 1 (vgplugin.h): a directory of PKWARE DCL imploded files, as the Netscape
 * and EarthLink installer on MechWarrior 2: Mercenaries' disc keeps its parts (EARTH/ACCESS.Z, JAVABIN.Z, NPROGRAM.Z,
 * WSYSTEM.Z, JAVACLSS.Z). Over the segment engine (segrec.h); the streams are made again by PKWARE's implode (pkimp.h,
 * dcl.h). It reads no side inputs.
 *
 * THE FORMAT (little-endian; read from the five real files). u32 the file count n; n entries of 29 bytes: the file's
 * name (13 bytes, NUL-terminated, the bytes after the NUL whatever the tool's buffer held), a FILETIME (8 bytes), u32
 * where its stream begins and u32 where it ends; the streams back to back from 4 + 29 n to the file's end. Each stream is
 * PKWARE DCL implode (two header bytes: literal mode 0 or 1, dictionary bits 4 to 6).
 *
 * CONTENT: every file exploded, in order. MEMBERS: every file by its name (sr_list's rules). SEGMENTS: the header and
 * entries RAW; each stream CODED (kind 3: arg = mode | dictionary bits << 8, the content its exploded bytes, the record
 * the bytes after implode's output, at most PKI_TAIL_MAX) when implode makes it again, else KEEP (its bytes kept, its
 * exploded bytes in the content: the per-member fallback); a stream that does not explode is STORED (its member is the
 * stream's bytes).
 *
 * RECORD: layout DCLDIR/1, segrec.h's with the magic "VGDCLD1\0" (no head). It never changes within this version.
 *
 * Recognised: 1 to 4096 entries, names NUL-terminated within their 13 bytes and not empty, every stream inside the file,
 * the first right after the entries, each beginning where the one before ends, the last ending at the file's end.
 *
 * VERSION 2 (arc-implode, 12-29: the no-fallback ruling of 12-28) reads the same files and keeps every exact path of
 * version 1: the count and entries RAW, every stream PKWARE's implode makes again CODED (kind 3, the same arg and tail).
 * It keeps nothing SR_KEEP: a stream that explodes but that implode does not make again refuses the file (a plugin gap,
 * named in the refusal; the entries state no decoded size, so such a stream is not taken for damage). A stream that does
 * not explode is DAMAGED AS SHIPPED: kept exactly as shipped, a member of its own named "<its name>.dcl" whose bytes are
 * the stream's (SR_STORED; version 1 kept it the same way under its own name). An EMPTY file's stream (its header and
 * end marker: too short for PKWARE's reader, which reads a byte ahead, so version 1 stored it) is an empty member made by
 * the coded path when it is exactly implode's stream of no bytes. Every real file in the library (48 records:
 * MechWarrior 2's and Mercenaries' EARTH and EARTHLNK parts) is made by version 1's coded path alone. RECORD:
 * layout DCLDIR/2, segrec.h's with the magic "VGDCLD2\0" (no head); its encoder refuses a record with a kept segment.
 * record_kept: 0, UINT64_MAX when the record does not read as version 2's. Seeking: each stream is a segment; a read
 * inside one runs its implode from its start.
 */
#include "vgplugin.h"
#include "segrec.h"
#include "pkimp.h"

#include <stdlib.h>
#include <string.h>

#define WHO "dcldir"
#define ENT 29u
#define NMAX 4096u
#define K_IMP SR_CODED

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct dd {
    uint32_t n;
    unsigned char *ents;           /* n * ENT bytes */
} dd;

static void dd_free(dd *d) { free(d->ents); memset(d, 0, sizeof *d); }

static int read_dd(const vg_reader *c, dd *d)
{
    memset(d, 0, sizeof *d);
    unsigned char h[4];
    if (c->size < 4 + ENT || sr_rd(c, 0, h, 4) != VG_OK) return VG_ERR;
    uint32_t n = le32(h);
    if (n == 0 || n > NMAX || 4 + (uint64_t)n * ENT > c->size) return VG_ERR;
    d->ents = malloc((size_t)n * ENT);
    if (!d->ents || sr_rd(c, 4, d->ents, (size_t)n * ENT) != VG_OK) { dd_free(d); return VG_ERR; }
    d->n = n;
    uint64_t prev = 4 + (uint64_t)n * ENT;
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *e = d->ents + (size_t)i * ENT;
        if (e[0] == 0 || !memchr(e, 0, 13)) { dd_free(d); return VG_ERR; }
        uint64_t s = le32(e + 21), t = le32(e + 25);
        if (s != prev || t < s || t > c->size || t - s > SR_MAX_SEG) { dd_free(d); return VG_ERR; }
        prev = t;
    }
    if (prev != c->size) { dd_free(d); return VG_ERR; }
    return VG_OK;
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

static const sr_plugin SP = { WHO, { 'V', 'G', 'D', 'C', 'L', 'D', '1', 0 }, 1, gen, g_new, g_free, g_check };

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
        const unsigned char *e = d->ents + (size_t)i * ENT;
        uint64_t s = le32(e + 21), n = le32(e + 25) - s;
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
    const unsigned char *e = L->d->ents + (size_t)i * ENT;
    uint64_t size = exploded ? dn : n;
    if (sr_list_add(L->l, e, strlen((const char *)e), L->cat, size, L->err, L->errlen) != VG_OK) return 1;
    L->cat += size;
    return 0;
}

static int dcldir_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    dd d;
    if (read_dd(c, &d) != VG_OK) { sr_seterr(err, errlen, WHO ": not a directory of DCL imploded files"); return VG_ERR; }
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

static int dcldir_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    dd d;
    if (err && errlen) err[0] = 0;
    if (read_dd(c, &d) != VG_OK) { sr_seterr(err, errlen, WHO ": not a directory of DCL imploded files"); return VG_ERR; }
    dst D = { sr_build_new(&SP, content, record, NULL, 0, err, errlen), c, pki_new(), err, errlen };
    int rc = VG_ERR;
    if (!D.b || !D.w) { if (D.b) sr_seterr(err, errlen, WHO ": out of memory"); goto done; }
    if (sr_raw(D.b, c, 0, 4 + (uint64_t)d.n * ENT, err, errlen) != VG_OK) goto done;
    walk_cb k = { d_file, &D, 0 };
    if (walk(c, &d, &k, err, errlen) != VG_OK) goto done;
    rc = sr_finish(D.b, c->size, err, errlen);
done:
    sr_build_free(D.b);
    pki_free(D.w);
    dd_free(&d);
    return rc;
}

static int dcldir_recognise(const vg_reader *c)
{
    dd d;
    if (read_dd(c, &d) != VG_OK) return 0;
    unsigned char h[2];
    int ok = sr_rd(c, 4 + (uint64_t)d.n * ENT, h, 2) == VG_OK && h[0] <= 1 && h[1] >= 4 && h[1] <= 6;
    dd_free(&d);
    return ok;
}

static uint64_t dcldir_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *dcldir_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int dcldir_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void dcldir_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t dcldir_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_dcldir = {
    VG_PLUGIN_ABI, "DCLDIR", 1,
    "A directory of PKWARE DCL imploded files (the Netscape/EarthLink installer's .Z parts): the files exploded, made again "
    "by PKWARE's implode",
    dcldir_recognise, dcldir_list, dcldir_decode, dcldir_encoded_size, dcldir_encoder_open, dcldir_encode, dcldir_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = dcldir_record_kept
};

/* ---- record_kept (vgplugin.h): the coded kind is PKWARE's implode, its record the bytes after the end marker (layout):
 * exact; SR_KEEP keeps its bytes ---- */
static uint64_t dcldir_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 1u, NULL); }

/* ==== version 2 (arc-implode, 12-29): no fallback; a stream that does not explode kept as shipped ("<name>.dcl") ===== */

static const sr_plugin SP2 = { WHO, { 'V', 'G', 'D', 'C', 'L', 'D', '2', 0 }, 1, gen, g_new, g_free, g_check };

static int l2_file(void *u, uint32_t i, const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, int exploded)
{
    (void)src; (void)dec;
    lst *L = u;
    const unsigned char *e = L->d->ents + (size_t)i * ENT;
    unsigned char nm[13 + 4];
    size_t nn = strlen((const char *)e);
    uint64_t size = dn;
    memcpy(nm, e, nn);
    if (!exploded) { memcpy(nm + nn, ".dcl", 4); nn += 4; size = n; }
    if (sr_list_add(L->l, nm, nn, L->cat, size, L->err, L->errlen) != VG_OK) return 1;
    L->cat += size;
    return 0;
}

static int dcldir2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    dd d;
    if (read_dd(c, &d) != VG_OK) { sr_seterr(err, errlen, WHO ": not a directory of DCL imploded files"); return VG_ERR; }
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
    if (!exploded) return sr_stored(D->b, D->c, sr_build_at(D->b), n, D->err, D->errlen) != VG_OK;
    size_t keep;
    if (pki_match(D->w, src, n, dec, dn, &keep) == 0) {
        const uint32_t arg = (uint32_t)src[0] | (uint32_t)src[1] << 8;
        int r = sr_check(D->b, sr_build_count(D->b), K_IMP, arg, src, n, dec, dn, src + keep, n - keep, D->err, D->errlen);
        if (r < 0) return 1;
        if (r) return sr_put(D->b, K_IMP, arg, n, dec, dn, src + keep, n - keep, D->err, D->errlen) != VG_OK;
    }
    sr_seterr(D->err, D->errlen, WHO ": the stream of %s (%llu bytes) is not one PKWARE's implode makes again (a plugin gap; "
              "version 2 keeps no stream)", (const char *)(D->d->ents + (size_t)i * ENT), (unsigned long long)n);
    return 1;
}

static int dcldir2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    dd d;
    if (err && errlen) err[0] = 0;
    if (read_dd(c, &d) != VG_OK) { sr_seterr(err, errlen, WHO ": not a directory of DCL imploded files"); return VG_ERR; }
    dst2 D = { sr_build_new(&SP2, content, record, NULL, 0, err, errlen), c, pki_new(), err, errlen, &d };
    int rc = VG_ERR;
    if (!D.b || !D.w) { if (D.b) sr_seterr(err, errlen, WHO ": out of memory"); goto done; }
    if (sr_raw(D.b, c, 0, 4 + (uint64_t)d.n * ENT, err, errlen) != VG_OK) goto done;
    walk_cb k = { d2_file, &D, 1 };
    if (walk(c, &d, &k, err, errlen) != VG_OK) goto done;
    rc = sr_finish(D.b, c->size, err, errlen);
done:
    sr_build_free(D.b);
    pki_free(D.w);
    dd_free(&d);
    return rc;
}

static uint64_t dcldir2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP2, content, record, err, errlen); }
static void *dcldir2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    sr_enc *e = sr_enc_open(&SP2, content, record, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, WHO ": a DCLDIR/2 record keeps no bytes (it holds a kept segment)"); return NULL; }
    return e;
}

/* record_kept: RAW, STORED and kind 3 (implode's mode, dictionary size and tail) are layout and parameters; a record with
 * a kept segment does not read as version 2's (UINT64_MAX) */
static uint64_t dcldir2_record_kept(const vg_reader *record)
{
    sr_seg *s = NULL;
    uint64_t ns = 0;
    if (sr_record_segs(&SP2, record, &s, &ns) != VG_OK) return UINT64_MAX;
    for (uint64_t i = 0; i < ns; ++i) if (s[i].kind == SR_KEEP) { free(s); return UINT64_MAX; }
    free(s);
    return sr_record_kept(&SP2, record, 1u, NULL);
}

const vg_plugin vg_plugin_dcldir2 = {
    VG_PLUGIN_ABI, "DCLDIR", 2,
    "directory of PKWARE DCL imploded files (EarthLink/Netscape installer parts): made again by PKWARE's implode; damaged streams kept as shipped; no fallback",
    dcldir_recognise, dcldir2_list, dcldir2_decode, dcldir2_encoded_size, dcldir2_encoder_open, dcldir_encode, dcldir_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = dcldir2_record_kept
};
