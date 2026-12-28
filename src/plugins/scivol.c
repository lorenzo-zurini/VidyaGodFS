/* scivol.c - the SCIVOL format plugin, version 1 (vgplugin.h): the resource volumes of Sierra's SCI interpreter, SCI0
 * to SCI1.0 (RESOURCE.000 ... RESOURCE.0nn: King's Quest IV, King's Quest I's 1990 remake, Leisure Suit Larry 5, ...).
 * Segments, record and listing: segrec.h. It reads no side inputs: a volume holds its resources one after another, each
 * behind its own header, so RESOURCE.MAP (the index the interpreter reads) is not needed to read or rebuild it.
 *
 * THE FORMAT (little-endian). Resources back to back to the volume's end, each a header then its stored bytes:
 *   SCI0 header (8 bytes): the id (type << 11 | number), the stored size + 4, the decoded size, the method:
 *     0 stored, 1 LZW, 2 Huffman (scicomp.h), 3 and 4 LZW1 (a view's or a picture's, decoded to a reordered layout).
 *   SCI1 header (9 bytes): the type | 0x80 (a byte), the number, the stored size + 4, the decoded size, the method:
 *     0 stored, 1 Huffman, 2 LZW1, 3 LZW1 of a view, 4 LZW1 of a picture.
 * A volume is SCI0's or SCI1's when every header of that kind walks it to its very end (SCI1's: every type byte with
 * its top bit set) and one resource at least has stored bytes; SCI1's is tried first. Recognised: such a walk of two
 * resources at least.
 * The LZW1 of a view or a picture decodes to the resource in its stored layout: the interpreter then reorders it into
 * the size the header states. The member is that stored layout as LZW1 makes it (its own size).
 *
 * PIECES: each resource's stored bytes. Everything else (the headers) is kept RAW.
 * CONTENT: each resource's decoded bytes, in volume order. MEMBERS: "<type>.<number>" (view.000, pic.100, script.012,
 * text.300, sound.004, memory, vocab, font, cursor, patch, bitmap, palette, cdaudio, audio, sync, message, map, heap;
 * "type<n>" for others), a resource met twice gets "~2" (segrec.h's listing).
 *
 * RECORD LAYOUT SCIVOL/1 (segrec.h: blobs, table, head, trailer magic "VGSCIV01"; no head). Segment kinds:
 *   SR_RAW (a header), SR_STORED (a stored resource), SR_KEEP (a coded one no coding below makes again);
 *   K_LZW (3): an LZW stream (arg 0: SCI0's, 1: SCI1's LZW1). Its record is the encoder's plan as varints: flags (1: a
 *     reset code first, 2: the end code), the zero bytes after the stream, the default codes between resets (SCI0's
 *     tool: 3839), the number of resets that come elsewhere and, per reset, the codes before it.
 *   K_HUF (4): a Huffman stream; arg 1: the terminator's escape written; arg | 0x200: the stream's last byte is the
 *     record's last byte (Sierra's tool left stray bits after the stream's end). Its record is the stream's tree (the
 *     node count, the terminator and the nodes), then that last byte when arg says so.
 *
 * Bounds: a resource of at most 64 KiB stored and decoded, as the 16-bit sizes allow (LZW1's stored layouts: 1 MiB).
 */
#include "scicomp.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LAYOUT_MAX (1u << 20)
enum { K_LZW = SR_CODED, K_HUF = SR_CODED + 1 };
enum { M_STORED, M_LZW0, M_LZW1, M_LZW1R, M_HUF, M_OTHER };

static unsigned rd16(const unsigned char *p) { return (unsigned)p[0] | (unsigned)p[1] << 8; }

static const char *const TYPES[18] = { "view", "pic", "script", "text", "sound", "memory", "vocab", "font", "cursor", "patch",
                                       "bitmap", "palette", "cdaudio", "audio", "sync", "message", "map", "heap" };

typedef struct sres { uint64_t at, hl, cs, us; unsigned type, number, method; } sres;

typedef struct svol { int sci1; sres *r; size_t n; } svol;

static int how(int sci1, unsigned m)
{
    if (m == 0) return M_STORED;
    if (!sci1) return m == 1 ? M_LZW0 : m == 2 ? M_HUF : (m == 3 || m == 4) ? M_LZW1R : M_OTHER;
    return m == 1 ? M_HUF : m == 2 ? M_LZW1 : (m == 3 || m == 4) ? M_LZW1R : M_OTHER;
}

/* the walk of one header kind over the volume: 1 when its resources end exactly at the volume's end */
static int walk(const vg_reader *c, int sci1, svol *v)
{
    uint64_t at = 0;
    size_t n = 0, cap = 0;
    sres *r = NULL;
    const unsigned hl = sci1 ? 9 : 8;
    while (at < c->size) {
        unsigned char h[9];
        if (c->size - at < hl || sr_rd(c, at, h, hl) != VG_OK) goto no;
        sres x;
        x.at = at; x.hl = hl;
        if (sci1) {
            if (!(h[0] & 0x80)) goto no;
            x.type = h[0] & 0x7F; x.number = rd16(h + 1); x.cs = rd16(h + 3); x.us = rd16(h + 5); x.method = rd16(h + 7);
        } else {
            unsigned id = rd16(h);
            x.type = id >> 11; x.number = id & 0x7FF; x.cs = rd16(h + 2); x.us = rd16(h + 4); x.method = rd16(h + 6);
        }
        if (x.cs < 4 || x.cs - 4 > c->size - at - hl) goto no;
        x.cs -= 4;
        int m = how(sci1, x.method);
        if (m == M_OTHER || (m == M_STORED && x.cs != x.us)) goto no;
        if (n == VG_MAX_MEMBERS) goto no;
        if (n == cap) {
            cap = cap ? cap * 2 : 256;
            sres *q = realloc(r, cap * sizeof *r);
            if (!q) goto no;
            r = q;
        }
        r[n++] = x;
        at += hl + x.cs;
    }
    if (n == 0) goto no;
    {   /* (a few bytes that happen to walk are no volume: one resource of bytes at least) */
        int any = 0;
        for (size_t i = 0; i < n; ++i) if (r[i].cs) any = 1;
        if (!any) goto no;
    }
    if (v) { v->sci1 = sci1; v->r = r; v->n = n; } else free(r);
    return 1;
no:
    free(r);
    return 0;
}

static int vopen(svol *v, const vg_reader *c, char *err, size_t errlen)
{
    memset(v, 0, sizeof *v);
    if (walk(c, 1, v) || walk(c, 0, v)) return VG_OK;
    sr_seterr(err, errlen, "scivol: not an SCI resource volume (no header kind walks it to its end)");
    return VG_ERR;
}

static void name_of(const sres *x, char *buf, size_t n)
{
    if (x->type < 18) snprintf(buf, n, "%s.%03u", TYPES[x->type], x->number);
    else snprintf(buf, n, "type%u.%03u", x->type, x->number);
}

/* ---- the record's plans --------------------------------------------------------------------------------------------- */

static size_t put_plan(unsigned char *p, const scilzw_plan *pl)
{
    size_t k = 0;
    k += sr_put_v(p + k, (uint64_t)(pl->lead ? 1 : 0) | (pl->end ? 2 : 0));
    k += sr_put_v(p + k, pl->pad);
    k += sr_put_v(p + k, pl->dflt);
    k += sr_put_v(p + k, pl->nepochs);
    for (uint32_t i = 0; i < pl->nepochs; ++i) k += sr_put_v(p + k, pl->epoch[i]);
    return k;
}

static int get_plan(const unsigned char *p, size_t n, scilzw_plan *pl, uint32_t *ep)
{
    size_t i = 0;
    uint64_t f, pad, dflt, ne;
    if (sr_get_v(p, n, &i, &f) || sr_get_v(p, n, &i, &pad) || sr_get_v(p, n, &i, &dflt) || sr_get_v(p, n, &i, &ne)) return -1;
    if (f > 3 || pad > 64 || dflt > 0xFFFFFF || ne > SCILZW_MAXEPOCH) return -1;
    for (uint64_t k = 0; k < ne; ++k) {
        uint64_t e;
        if (sr_get_v(p, n, &i, &e) || e == 0 || e > 0xFFFFFF) return -1;
        ep[k] = (uint32_t)e;
    }
    if (i != n) return -1;
    pl->lead = (int)(f & 1); pl->end = (int)(f >> 1 & 1);
    pl->pad = (uint32_t)pad; pl->dflt = (uint32_t)dflt; pl->nepochs = (uint32_t)ne; pl->epoch = ep;
    return 0;
}

/* ---- the generator ------------------------------------------------------------------------------------------------- */

typedef struct gstate { scilzw *w; uint32_t ep[SCILZW_MAXEPOCH]; } gstate;

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n) { sr_seterr(err, errlen, "scivol: the record's head does not read"); return NULL; }
    gstate *g = calloc(1, sizeof *g);
    if (g) g->w = scilzw_new();
    if (!g || !g->w) { if (g) free(g); sr_seterr(err, errlen, "scivol: out of memory"); return NULL; }
    return g;
}

static void g_free(void *s)
{
    gstate *g = s;
    if (g) { scilzw_free(g->w); free(g); }
}

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    int ok = s->n <= 0xFFFF && s->c_n <= LAYOUT_MAX;
    if (s->kind == K_LZW) ok = ok && s->arg <= 1 && s->r_n <= 16 + 5 * SCILZW_MAXEPOCH;
    else if (s->kind == K_HUF) ok = ok && (s->arg & ~0x3FFu) == 0 && s->r_n >= 4 && s->r_n <= 2 + 512 + 1;
    else ok = 0;
    if (!ok) { sr_seterr(err, errlen, "scivol: a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    gstate *g = state;
    const size_t n = (size_t)s->n;
    if (s->kind == K_LZW) {
        scilzw_plan pl;
        if (get_plan(rec, (size_t)s->r_n, &pl, g->ep)) { sr_seterr(err, errlen, "scivol: an LZW stream's plan does not read"); return VG_ERR; }
        if (scilzw_encode(g->w, s->arg ? SCI_LZW1 : SCI_LZW0, content, (size_t)s->c_n, &pl, out, n) != n) {
            sr_seterr(err, errlen, "scivol: an LZW stream is not made again");
            return VG_ERR;
        }
        return VG_OK;
    }
    const int last = (s->arg & 0x200) != 0;
    const size_t hn = (size_t)s->r_n - (last ? 1 : 0);
    if (hn < 2 || hn != 2 + 2 * (size_t)rec[0] || scihuf_encode(rec, hn, content, (size_t)s->c_n, (int)(s->arg & 1), out, n) != n) {
        sr_seterr(err, errlen, "scivol: a Huffman stream is not made again");
        return VG_ERR;
    }
    if (last) out[n - 1] = rec[s->r_n - 1];
    return VG_OK;
}

static const sr_plugin SP = { "scivol", { 'V', 'G', 'S', 'C', 'I', 'V', '0', '1' }, 2, gen, g_new, g_free, g_check };

/* ---- the calls ------------------------------------------------------------------------------------------------------- */

/* recognised: a walk of either kind, of two resources at least (every real volume holds dozens: 66 to 342 in the 20
 * met; a lone resource is too little to tell a volume, e.g. MechWarrior 4's 10-byte "{handle}" records walk as one) */
static int many(const vg_reader *c, int sci1)
{
    svol v;
    if (!walk(c, sci1, &v)) return 0;
    free(v.r);
    return v.n >= 2;
}
static int scivol_recognise(const vg_reader *c) { return c->size >= 8 && (many(c, 1) || many(c, 0)); }

/* a resource's decoded size as the content holds it (LZW1 of a view or picture: its stored layout, decoded) */
static int decoded(gstate *g, const svol *v, const sres *x, const unsigned char *src, unsigned char *dec, size_t *dn, scilzw_info *inf)
{
    int m = how(v->sci1, x->method);
    if (m == M_HUF) {
        if (scihuf_decode(src, (size_t)x->cs, dec, (size_t)x->us) == SIZE_MAX) return -1;
        *dn = (size_t)x->us;
        return 0;
    }
    size_t cap = m == M_LZW1R ? LAYOUT_MAX : (size_t)x->us;
    size_t u = scilzw_decode(g->w, m == M_LZW0 ? SCI_LZW0 : SCI_LZW1, src, (size_t)x->cs, dec, cap, inf);
    if (u == SIZE_MAX || (m != M_LZW1R && inf->made != x->us)) return -1;
    *dn = inf->made;
    return 0;
}

static int scivol_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    svol v;
    if (vopen(&v, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    gstate *g = g_new(NULL, 0, err, errlen);
    unsigned char *src = malloc(0x10000), *dec = malloc(LAYOUT_MAX);
    scilzw_info *inf = malloc(sizeof *inf);
    if (!l || !g || !src || !dec || !inf) { sr_seterr(err, errlen, "scivol: out of memory"); goto done; }
    uint64_t at = 0;
    for (size_t i = 0; i < v.n; ++i) {
        const sres *x = &v.r[i];
        size_t dn = (size_t)x->us;
        if (how(v.sci1, x->method) == M_LZW1R) {
            /* (the stored layout's size is known only by decoding it) */
            if (sr_rd(c, x->at + x->hl, src, (size_t)x->cs) != VG_OK) { sr_seterr(err, errlen, "scivol: the volume does not read"); goto done; }
            if (decoded(g, &v, x, src, dec, &dn, inf)) { sr_seterr(err, errlen, "scivol: the resource at %llu does not decode", (unsigned long long)x->at); goto done; }
        }
        char name[64];
        name_of(x, name, sizeof name);
        if (sr_list_add(l, (const unsigned char *)name, strlen(name), at, dn, err, errlen) != VG_OK) goto done;
        at += dn;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    g_free(g);
    free(src); free(dec); free(inf);
    free(v.r);
    return rc;
}

static int scivol_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    svol v;
    if (vopen(&v, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    uint64_t nst = 0, nlzw = 0, nhuf = 0, nkeep = 0, nlast = 0, nplan = 0;
    unsigned char *src = malloc(0x10000), *dec = malloc(LAYOUT_MAX), rec[16 + 5 * SCILZW_MAXEPOCH + 600];
    scilzw_info *inf = malloc(sizeof *inf);
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    gstate *g = sr_build_state(b);
    if (!src || !dec || !inf) { sr_seterr(err, errlen, "scivol: out of memory"); goto done; }
    for (size_t i = 0; i < v.n; ++i) {
        const sres *x = &v.r[i];
        if (sr_raw(b, c, x->at, x->hl, err, errlen) != VG_OK) goto done;
        const uint64_t at = x->at + x->hl;
        const int m = how(v.sci1, x->method);
        if (m == M_STORED) {
            if (sr_stored(b, c, at, x->cs, err, errlen) != VG_OK) goto done;
            ++nst;
            continue;
        }
        if (sr_rd(c, at, src, (size_t)x->cs) != VG_OK) { sr_seterr(err, errlen, "scivol: the volume does not read"); goto done; }
        size_t dn = 0;
        if (decoded(g, &v, x, src, dec, &dn, inf)) {
            sr_seterr(err, errlen, "scivol: the resource at %llu (method %u) does not decode to its %llu bytes", (unsigned long long)x->at, x->method, (unsigned long long)x->us);
            goto done;
        }
        int r = 0;
        if (m == M_HUF) {
            size_t hn = 2 + 2 * (size_t)src[0];
            memcpy(rec, src, hn);
            for (int term = 1; !r && term >= 0; --term) {
                for (int last = 0; !r && last < 2; ++last) {
                    size_t rn = hn;
                    if (last) rec[rn++] = src[x->cs - 1];
                    unsigned arg = (unsigned)term | (last ? 0x200u : 0);
                    r = sr_check(b, sr_build_count(b), K_HUF, arg, src, x->cs, dec, dn, rec, rn, err, errlen);
                    if (r < 0) goto done;
                    if (r && sr_put(b, K_HUF, arg, x->cs, dec, dn, rec, rn, err, errlen) != VG_OK) goto done;
                    if (r) { ++nhuf; nlast += (uint64_t)last; }
                }
            }
        } else {
            /* the plan the stream shows: its resets, its end code, the zero bytes after it */
            size_t used = (size_t)((inf->bits + 7) >> 3);
            int zeros = 1;
            for (size_t k = used; k < x->cs; ++k) if (src[k]) zeros = 0;
            if (zeros && x->cs - used <= 64) {
                uint32_t dflt = 0, ne = inf->nepochs;
                if (m == M_LZW0 && ne) {
                    /* SCI0's tool: every reset 3839 codes after the one before */
                    int all = 1;
                    for (uint32_t k = 0; k < ne; ++k) if (inf->epoch[k] != 3839) all = 0;
                    if (all) { dflt = 3839; ne = 0; }
                } else if (m == M_LZW0) dflt = 3839;
                scilzw_plan pl = { inf->lead, inf->ended, ne, dflt, (uint32_t)(x->cs - used), inf->epoch };
                size_t rn = put_plan(rec, &pl);
                unsigned arg = m == M_LZW0 ? 0 : 1;
                r = sr_check(b, sr_build_count(b), K_LZW, arg, src, x->cs, dec, dn, rec, rn, err, errlen);
                if (r < 0) goto done;
                if (r && sr_put(b, K_LZW, arg, x->cs, dec, dn, rec, rn, err, errlen) != VG_OK) goto done;
                if (r) { ++nlzw; nplan += ne; }
            }
        }
        if (!r) {
            if (sr_keep(b, src, x->cs, dec, dn, err, errlen) != VG_OK) goto done;
            ++nkeep;
        }
    }
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "scivol: %llu stored, %llu LZW made again (%llu resets named), %llu Huffman (%llu with their last byte kept), %llu kept",
                  (unsigned long long)nst, (unsigned long long)nlzw, (unsigned long long)nplan, (unsigned long long)nhuf,
                  (unsigned long long)nlast, (unsigned long long)nkeep);
done:
    sr_build_free(b);
    free(src); free(dec); free(inf);
    free(v.r);
    return rc;
}

static uint64_t scivol_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *scivol_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int scivol_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void scivol_encoder_close(void *e) { sr_enc_close(e); }

/* ---- arc-codecs (12-21): Sierra's SCI resource volumes ---- */
/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t scivol_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_scivol = {
    VG_PLUGIN_ABI, "SCIVOL", 1,
    "Sierra SCI0/SCI1 resource volume (RESOURCE.00n): its LZW, LZW1 and Huffman resources made again as Sierra's tools made them; record SCIVOL/1",
    scivol_recognise, scivol_list, scivol_decode, scivol_encoded_size, scivol_encoder_open, scivol_encode, scivol_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = scivol_record_kept
};

/* ---- record_kept (vgplugin.h): K_LZW (the encoder's plan: resets, end code, zeros) and K_HUF (the stream's tree and its
 * stray last byte) are parameters: exact; SR_KEEP keeps its bytes ---- */
static uint64_t scivol_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 3u, NULL); }
