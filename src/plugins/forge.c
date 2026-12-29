/* forge.c - the FORGE format plugin, versions 1, 2 and 3 (vgplugin.h): Ubisoft's .forge archives of the Scimitar/AnvilNext
 * engine, version 25 (Assassin's Creed, 2007/2008). Segments, record and listing: segrec.h. It reads no side inputs.
 *
 * THE FORMAT. "scimitar\0", the version (32-bit, 25), the offset of the FILE DATA HEADER (64-bit). That header: the entry
 * count, a word, 0 and -1 (64-bit each), the most entries, a word, the offset of the INDEX TABLE header (64-bit), which
 * holds the count, a word, the INDEX's offset, the next table's offset (64-bit each), two words, the NAME TABLE's offset
 * and its end (64-bit each; without a name table of 188 bytes per entry there, datafiles are named by their ids). The index: per entry (a DATAFILE) its offset (64-bit), its id and its data size (32-bit
 * each). The name table: per entry 188 bytes, its name (NUL-padded) at byte 44, 128 bytes long. A datafile is a 440-byte
 * header ("FILEDATA", its name, at byte 391 its id and data size again) and its DATA: either plain bytes, or COMPRESSED
 * SECTIONS back to back: the magic 33 AA FB 57 99 FA 04 10, a version (16-bit, 1), a type (8-bit; 1: LZO1X), the most
 * bytes a chunk decodes to and holds (16-bit each), the chunk count (16-bit), per chunk its decoded and stored size (16-bit
 * each), then per chunk an Adler-32 of its stored bytes (started from 0, not 1; 32-bit) and its stored bytes: an LZO1X
 * stream of its own, or the bytes as they are when its sizes are equal.
 *
 * PIECES: each datafile's data, the range its header states (between the datafile's offset and the next one's). The
 * rest (the headers, index and name table, the datafiles' headers, padding) is kept RAW.
 * CONTENT: each datafile's decoded data, in container order: its plain bytes, or its sections' chunks decoded, one after
 * the other. MEMBERS: every datafile, by its name (else its id as 8 hex digits), at its decoded data.
 * SEGMENTS: plain data is SR_STORED; a section's header and chunk table are RAW; a chunk (its checksum and bytes) is of
 * kind CHUNK: its arg bit 0 says it is stored, bit 1 that its checksum is kept in the record (when it is not the Adler-32
 * of its bytes); its record: that checksum, then (LZO1X) its ops (lztok.h; LZO is GPL: no compressor is vendored).
 * A section of another type or a chunk that does not decode to its size refuses the archive.
 * VERSION 2 keeps an LZO1X chunk as kind CHUNKM instead (its arg as CHUNK's): its record that checksum, then the LZ
 * model's body (lzmodel.h: what a predictor run over the chunk's decoded bytes does not guess, a few percent of the ops),
 * or kind CHUNK when the model does not make it or the ops are smaller. Its trailer's magic is VGFORGE2; version 1 is unchanged.
 *
 * VERSION 3 (arc-lzo8, 12-28; the no fallback ruling). RECORD LAYOUT FORGE/3 (trailer magic "VGFORGE3"): SR_RAW,
 * SR_STORED and one coded kind, K3_CHUNK (3): a chunk (its checksum and bytes); arg bit 0: stored (its bytes as they
 * are), bit 1: its checksum kept in the record (4 bytes, when it is not the Adler-32 from 0 of its bytes), bit 2: made by
 * lzo1x_999 level 8 + lzo1x_optimize (lzo999 V8) rather than level 8 alone (V8N); its record: that checksum or nothing.
 * Ubisoft's Scimitar tools called LZO's default lzo1x_999_compress (level 8, no optimize; found with LZO's releases run
 * as black boxes, lzo999.h). Versions 1 and 2's exact paths are carried: plain datafiles, raw headers, section headers
 * and chunk tables, stored chunks, derived and kept checksums. Their ops and model are gone: an LZO1X chunk neither
 * level 8 encoder makes exactly REFUSES the archive (a gap: the decode counts them all and names the count). Its encoder
 * refuses a record holding an SR_KEEP segment. Versions 1 and 2 are unchanged and read only their own layouts.
 * Seeking: a chunk is made again whole from its decoded bytes (at most 64 KiB).
 */
#include "lzmodel.h"
#include "lzo999.h"
#include "lztok.h"
#include "segrec.h"
#include "vgplugin.h"

#include <zlib.h>

#include <stdlib.h>
#include <string.h>

#define HDR 440u
#define NAME_ENTRY 188u
#define NAME_AT 44u
enum { K_CHUNK = SR_CODED, K_CHUNKM = SR_CODED + 1 };
static const unsigned char MAGIC[8] = { 0x33, 0xAA, 0xFB, 0x57, 0x99, 0xFA, 0x04, 0x10 };

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const unsigned char *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static uint16_t rd16(const unsigned char *p) { return (uint16_t)(p[0] | p[1] << 8); }
static void wr32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

typedef struct fent { uint64_t off, data_at, size, end, content_at, us; uint32_t id; char name[129]; int sections; } fent;

typedef struct farc { fent *e; size_t ne; uint64_t content; } farc;

static void ffree(farc *a) { free(a->e); memset(a, 0, sizeof *a); }

static int sort_cmp(const void *x, const void *y)
{
    const fent *a = x, *b = y;
    return a->off < b->off ? -1 : a->off > b->off;
}

/* walks a datafile's sections (headers only): their decoded size, or -1; *secs: whether it is sections at all */
static int64_t walk(const vg_reader *c, const fent *e, int *secs, char *err, size_t errlen)
{
    unsigned char h[17];
    uint64_t p = e->data_at, end = e->data_at + e->size, us = 0;
    *secs = 0;
    if (e->size >= 17 && sr_rd(c, p, h, 17) == VG_OK && memcmp(h, MAGIC, 8) == 0) *secs = 1;
    if (!*secs) return (int64_t)e->size;
    unsigned char *t = malloc(4 * 65536u);
    if (!t) { sr_seterr(err, errlen, "forge: out of memory"); return -1; }
    while (p < end) {
        if (end - p < 17 || sr_rd(c, p, h, 17) != VG_OK || memcmp(h, MAGIC, 8) != 0) break;   /* the rest is kept RAW */
        unsigned nch = rd16(h + 15);
        if (h[10] != 1) { free(t); sr_seterr(err, errlen, "forge: a section of type %u (only LZO1X, type 1, is read)", h[10]); return -1; }
        if (end - p - 17 < 4u * nch || sr_rd(c, p + 17, t, 4u * nch) != VG_OK) { free(t); sr_seterr(err, errlen, "forge: a section's chunk table runs past its datafile"); return -1; }
        p += 17 + 4u * nch;
        for (unsigned k = 0; k < nch; ++k) {
            uint64_t u = rd16(t + 4 * k), cs = rd16(t + 4 * k + 2);
            if (end - p < 4 + cs) { free(t); sr_seterr(err, errlen, "forge: a section's chunks run past its datafile"); return -1; }
            p += 4 + cs;
            us += u;
        }
    }
    free(t);
    return (int64_t)us;
}

static int fopen_(farc *a, const vg_reader *c, int sizes, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    unsigned char h[64];
    if (c->size < 64 || sr_rd(c, 0, h, 21) != VG_OK || memcmp(h, "scimitar", 9) != 0 || rd32(h + 9) != 25) {
        sr_seterr(err, errlen, "forge: not a version 25 .forge"); return VG_ERR;
    }
    uint64_t fdh = rd64(h + 13);
    if (fdh > c->size - 40 || sr_rd(c, fdh, h, 40) != VG_OK) { sr_seterr(err, errlen, "forge: its file data header does not fit it"); return VG_ERR; }
    uint64_t ith = rd64(h + 32);
    if (ith > c->size - 48 || sr_rd(c, ith, h, 48) != VG_OK) { sr_seterr(err, errlen, "forge: its index table header does not fit it"); return VG_ERR; }
    uint64_t n = rd32(h), idx = rd64(h + 8), names = rd64(h + 32), names_end = rd64(h + 40);
    if (n > VG_MAX_MEMBERS || idx > c->size || 16 * n > c->size - idx) { sr_seterr(err, errlen, "forge: its index does not fit it"); return VG_ERR; }
    int named = names <= c->size && names_end <= c->size && names_end >= names && names_end - names == NAME_ENTRY * n;
    a->e = calloc(n ? (size_t)n : 1, sizeof *a->e);
    unsigned char *ix = malloc(n ? 16 * (size_t)n : 1), *nm = named ? malloc(NAME_ENTRY * (size_t)n + 1) : NULL;
    if (!a->e || !ix || (named && !nm)) { free(ix); free(nm); ffree(a); sr_seterr(err, errlen, "forge: out of memory"); return VG_ERR; }
    if (sr_rd(c, idx, ix, 16 * (size_t)n) != VG_OK || (named && sr_rd(c, names, nm, NAME_ENTRY * (size_t)n) != VG_OK)) {
        free(ix); free(nm); ffree(a); sr_seterr(err, errlen, "forge: its index does not read"); return VG_ERR;
    }
    a->ne = (size_t)n;
    for (size_t i = 0; i < a->ne; ++i) {
        fent *e = &a->e[i];
        e->off = rd64(ix + 16 * i);
        e->id = rd32(ix + 16 * i + 8);
        e->size = rd32(ix + 16 * i + 12);
        if (named) {
            memcpy(e->name, nm + NAME_ENTRY * i + NAME_AT, 128);
            e->name[128] = 0;
        }
        if (!e->name[0]) {
            static const char H[] = "0123456789abcdef";
            for (int k = 0; k < 8; ++k) e->name[k] = H[(e->id >> (28 - 4 * k)) & 15];
            e->name[8] = 0;
        }
    }
    free(ix);
    free(nm);
    qsort(a->e, a->ne, sizeof *a->e, sort_cmp);
    uint64_t lo = 21, cat = 0;
    for (size_t i = 0; i < a->ne; ++i) {
        fent *e = &a->e[i];
        unsigned char fh[8 + 8];
        if (e->off < lo || e->off > c->size || c->size - e->off < HDR || e->size > c->size - e->off - HDR) {
            sr_seterr(err, errlen, "forge: a datafile at %llu overlaps another or runs past the end", (unsigned long long)e->off); ffree(a); return VG_ERR;
        }
        if (sr_rd(c, e->off, fh, 8) != VG_OK || memcmp(fh, "FILEDATA", 8) != 0 || sr_rd(c, e->off + 391, fh, 8) != VG_OK ||
            rd32(fh) != e->id || rd32(fh + 4) != e->size) {
            sr_seterr(err, errlen, "forge: the datafile at %llu has no header naming it", (unsigned long long)e->off); ffree(a); return VG_ERR;
        }
        e->data_at = e->off + HDR;
        e->end = e->data_at + e->size;
        lo = e->end;
        e->content_at = cat;
        if (sizes) {
            int64_t us = walk(c, e, &e->sections, err, errlen);
            if (us < 0) { ffree(a); return VG_ERR; }
            e->us = (uint64_t)us;
            cat += e->us;
        }
    }
    a->content = cat;
    return VG_OK;
}

/* ---- the generator ------------------------------------------------------------------------------------------------- */

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    int ok = (s->kind == K_CHUNK || s->kind == K_CHUNKM) && s->arg <= 3 && s->n >= 4 && s->n - 4 <= 65535 && s->c_n <= 65535 &&
             s->r_n >= ((s->arg & 2) ? 4u : 0u);
    if (ok && (s->arg & 1)) ok = s->kind == K_CHUNK && s->n - 4 == s->c_n && s->r_n == ((s->arg & 2) ? 4u : 0u);
    if (!ok) sr_seterr(err, errlen, "forge: a segment's sizes do not fit its kind");
    return ok ? VG_OK : VG_ERR;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    size_t kept = (s->arg & 2) ? 4 : 0;
    char e2[160];
    if (s->arg & 1) memcpy(out + 4, content, (size_t)s->c_n);
    else if (s->kind == K_CHUNKM) {
        if (lzm_build(state, LZM_LZO1X, rec + kept, (size_t)(s->r_n - kept), content, 0, s->c_n, out + 4, (size_t)(s->n - 4), e2, sizeof e2)) {
            sr_seterr(err, errlen, "forge: an LZO1X chunk's model does not make it (%s)", e2); return VG_ERR;
        }
    } else if (lzt_lzo1x_build(rec + kept, (size_t)(s->r_n - kept), content, s->c_n, out + 4, (size_t)(s->n - 4))) {
        sr_seterr(err, errlen, "forge: an LZO1X chunk's ops do not make it"); return VG_ERR;
    }
    if (kept) memcpy(out, rec, 4);
    else wr32(out, (uint32_t)adler32(0, out + 4, (uInt)(s->n - 4)));
    return VG_OK;
}

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head; (void)head_n;
    lzm_ctx *x = lzm_ctx_new();
    if (!x) sr_seterr(err, errlen, "forge: out of memory");
    return x;
}

static void g_free(void *state) { lzm_ctx_free(state); }

static const sr_plugin SP = { "forge", { 'V', 'G', 'F', 'O', 'R', 'G', 'E', '1' }, 1, gen, NULL, NULL, g_check };
static const sr_plugin SP2 = { "forge", { 'V', 'G', 'F', 'O', 'R', 'G', 'E', '2' }, 2, gen, g_new, g_free, g_check };

/* version 3 (arc-lzo8): one kind, K3_CHUNK; arg bit 0 stored, bit 1 checksum kept, bit 2 level 8 + optimize */
enum { K3_CHUNK = SR_CODED };
typedef struct g3 { lzo999 *l8n, *l8; } g3;

static int g3_check(const sr_seg *s, char *err, size_t errlen)
{
    int ok = s->kind == K3_CHUNK && s->arg <= 7 && s->n >= 4 && s->n - 4 <= 65535 && s->c_n <= 65535 && s->r_n == ((s->arg & 2) ? 4u : 0u);
    if (ok && (s->arg & 1)) ok = s->n - 4 == s->c_n && !(s->arg & 4);
    if (!ok) sr_seterr(err, errlen, "forge: a segment's sizes do not fit its kind");
    return ok ? VG_OK : VG_ERR;
}

static int gen3(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    g3 *g = state;
    if (s->arg & 1) memcpy(out + 4, content, (size_t)s->c_n);
    else if (lzo999_build((s->arg & 4) ? g->l8 : g->l8n, content, (size_t)s->c_n, NULL, 0, out + 4, (size_t)(s->n - 4)) != s->n - 4) {
        sr_seterr(err, errlen, "forge: an LZO1X chunk is not made again by lzo999 (%s)", (s->arg & 4) ? "level 8" : "level 8, no optimize");
        return VG_ERR;
    }
    if (s->arg & 2) memcpy(out, rec, 4);
    else wr32(out, (uint32_t)adler32(0, out + 4, (uInt)(s->n - 4)));
    return VG_OK;
}

static void g3_free(void *state)
{
    g3 *g = state;
    if (g) { lzo999_free(g->l8n); lzo999_free(g->l8); free(g); }
}

static void *g3_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n) { sr_seterr(err, errlen, "forge: the record's head does not read"); return NULL; }
    g3 *g = calloc(1, sizeof *g);
    if (g) { g->l8n = lzo999_new(); g->l8 = lzo999_new(); }
    if (!g || !g->l8n || !g->l8 || lzo999_variant(g->l8n, LZO999_1X, LZO999_V8N) || lzo999_variant(g->l8, LZO999_1X, LZO999_V8)) {
        g3_free(g); sr_seterr(err, errlen, "forge: out of memory"); return NULL;
    }
    return g;
}

static const sr_plugin SP3 = { "forge", { 'V', 'G', 'F', 'O', 'R', 'G', 'E', '3' }, 1, gen3, g3_new, g3_free, g3_check };

/* ---- the calls ------------------------------------------------------------------------------------------------------- */

static int forge_recognise(const vg_reader *c)
{
    unsigned char h[21];
    return c->size >= 64 && sr_rd(c, 0, h, 21) == VG_OK && memcmp(h, "scimitar", 9) == 0 && rd32(h + 9) == 25;
}

static int forge_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    farc a;
    if (fopen_(&a, c, 1, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, "forge: out of memory"); goto done; }
    for (size_t i = 0; i < a.ne; ++i)
        if (sr_list_add(l, (const unsigned char *)a.e[i].name, strlen(a.e[i].name), a.e[i].content_at, a.e[i].us, err, errlen) != VG_OK) goto done;
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    ffree(&a);
    return rc;
}

static int forge_decode_v(const vg_reader *c, int v2, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    farc a;
    if (fopen_(&a, c, 1, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    uint64_t nlzo = 0, nlzm = 0, nsto = 0, nkept = 0, nplain = 0;
    unsigned char *t = malloc(4 * 65536u), *src = malloc(65536 + 4), *dec = malloc(65536), *ops = malloc(65536 + 8);
    lzm_memory mem;
    memset(&mem, 0, sizeof mem);
    mem.trust = 1;   /* each body is checked as its segment (sr_check) */
    sr_build *b = sr_build_new(v2 ? &SP2 : &SP, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    if (!t || !src || !dec || !ops) { sr_seterr(err, errlen, "forge: out of memory"); goto done; }
    uint64_t pos = 0;
    for (size_t i = 0; i < a.ne; ++i) {
        const fent *e = &a.e[i];
        if (sr_raw(b, c, pos, e->data_at - pos, err, errlen) != VG_OK) goto done;
        pos = e->data_at;
        if (!e->sections) {
            if (sr_stored(b, c, e->data_at, e->size, err, errlen) != VG_OK) goto done;
            ++nplain;
            pos = e->end;
            continue;
        }
        uint64_t p = e->data_at, made = 0;
        unsigned char h[17];
        while (p < e->end && e->end - p >= 17 && sr_rd(c, p, h, 17) == VG_OK && memcmp(h, MAGIC, 8) == 0) {
            unsigned nch = rd16(h + 15);
            if (sr_rd(c, p + 17, t, 4u * nch) != VG_OK) { sr_seterr(err, errlen, "forge: the archive does not read"); goto done; }
            if (sr_raw(b, c, p, 17 + 4u * nch, err, errlen) != VG_OK) goto done;
            p += 17 + 4u * nch;
            for (unsigned k = 0; k < nch; ++k) {
                uint64_t u = rd16(t + 4 * k), cs = rd16(t + 4 * k + 2);
                if (sr_rd(c, p, src, (size_t)(4 + cs)) != VG_OK) { sr_seterr(err, errlen, "forge: the archive does not read"); goto done; }
                int stored = u == cs;
                size_t on = 0, used = 0;
                uint64_t got = 0;
                char e2[256] = "";
                if (stored) memcpy(dec, src + 4, (size_t)cs);
                else if (lzt_lzo1x_split(src + 4, (size_t)cs, dec, 0, u, ops + 4, &on, &got, &used, e2, sizeof e2) || got != u || used != cs) {
                    sr_seterr(err, errlen, "forge: a chunk at %llu does not decode to its %llu bytes %s", (unsigned long long)p, (unsigned long long)u, e2); goto done;
                }
                int keepck = rd32(src) != (uint32_t)adler32(0, src + 4, (uInt)cs);
                uint32_t arg = (uint32_t)stored | (keepck ? 2u : 0u);
                const unsigned char *rec = keepck ? ops : ops + 4;
                size_t rn = (keepck ? 4 : 0) + (stored ? 0 : on);
                if (keepck) memcpy(ops, src, 4);
                int r = 0;
                if (v2 && !stored) {
                    /* the model's body after the kept checksum, when it makes the ops (checked again as the segment) */
                    unsigned char *body = NULL;
                    size_t nb = 0;
                    int m = lzm_make(sr_build_state(b), LZM_LZO1X, ops + 4, on, dec, 0, u, &mem, &body, &nb, e2, sizeof e2);
                    if (m < 0) { sr_seterr(err, errlen, "forge: out of memory"); goto done; }
                    if (m && nb >= on) m = 0;   /* (the ops are smaller) */
                    unsigned char *mrec = m ? malloc(4 + nb) : NULL;
                    if (m && !mrec) { free(body); sr_seterr(err, errlen, "forge: out of memory"); goto done; }
                    if (m) {
                        memcpy(mrec, src, 4);
                        memcpy(mrec + 4, body, nb);
                        const unsigned char *mr = keepck ? mrec : mrec + 4;
                        size_t mn = (keepck ? 4 : 0) + nb;
                        r = sr_check(b, sr_build_count(b), K_CHUNKM, arg, src, 4 + cs, dec, u, mr, mn, err, errlen);
                        if (r > 0 && sr_put(b, K_CHUNKM, arg, 4 + cs, dec, u, mr, mn, err, errlen) != VG_OK) r = -1;
                        if (r > 0) { ++nlzm; if (keepck) ++nkept; }
                    }
                    free(body);
                    free(mrec);
                    if (r < 0) goto done;
                }
                if (!r) {
                    r = sr_check(b, sr_build_count(b), K_CHUNK, arg, src, 4 + cs, dec, u, rec, rn, err, errlen);
                    if (r < 0) goto done;
                    if (r) {
                        if (sr_put(b, K_CHUNK, arg, 4 + cs, dec, u, rec, rn, err, errlen) != VG_OK) goto done;
                        if (stored) ++nsto; else ++nlzo;
                        if (keepck) ++nkept;
                    } else if (sr_keep(b, src, 4 + cs, dec, u, err, errlen) != VG_OK) goto done;
                }
                p += 4 + cs;
                made += u;
            }
        }
        if (made != e->us) { sr_seterr(err, errlen, "forge: a datafile's sections changed under the decode"); goto done; }
        pos = p;
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK && v2)
        sr_seterr(err, errlen, "forge: %llu plain datafiles, %llu LZO1X chunks by the model, %llu by ops, %llu stored chunks, %llu checksums kept",
                  (unsigned long long)nplain, (unsigned long long)nlzm, (unsigned long long)nlzo, (unsigned long long)nsto, (unsigned long long)nkept);
    else if (rc == VG_OK)
        sr_seterr(err, errlen, "forge: %llu plain datafiles, %llu LZO1X chunks by ops, %llu stored chunks, %llu checksums kept", (unsigned long long)nplain,
                  (unsigned long long)nlzo, (unsigned long long)nsto, (unsigned long long)nkept);
done:
    sr_build_free(b);
    free(t); free(src); free(dec); free(ops);
    ffree(&a);
    return rc;
}

/* version 3: every LZO1X chunk by lzo999 level 8 (no optimize, then with it), or the archive is refused; the gaps are all
 * counted first (nothing is written once one is found) */
static int forge3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    farc a;
    if (fopen_(&a, c, 1, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    uint64_t n8n = 0, n8 = 0, nsto = 0, nkept = 0, nplain = 0, nlzo = 0, ngap = 0, gapbytes = 0;
    unsigned char *t = malloc(4 * 65536u), *src = malloc(65536 + 4), *dec = malloc(65536), *ops = malloc(65536 + 8);
    sr_build *b = sr_build_new(&SP3, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    if (!t || !src || !dec || !ops) { sr_seterr(err, errlen, "forge: out of memory"); goto done; }
    uint64_t pos = 0;
    for (size_t i = 0; i < a.ne; ++i) {
        const fent *e = &a.e[i];
        if (!ngap && sr_raw(b, c, pos, e->data_at - pos, err, errlen) != VG_OK) goto done;
        pos = e->data_at;
        if (!e->sections) {
            if (!ngap && sr_stored(b, c, e->data_at, e->size, err, errlen) != VG_OK) goto done;
            ++nplain;
            pos = e->end;
            continue;
        }
        uint64_t p = e->data_at, made = 0;
        unsigned char h[17];
        while (p < e->end && e->end - p >= 17 && sr_rd(c, p, h, 17) == VG_OK && memcmp(h, MAGIC, 8) == 0) {
            unsigned nch = rd16(h + 15);
            if (sr_rd(c, p + 17, t, 4u * nch) != VG_OK) { sr_seterr(err, errlen, "forge: the archive does not read"); goto done; }
            if (!ngap && sr_raw(b, c, p, 17 + 4u * nch, err, errlen) != VG_OK) goto done;
            p += 17 + 4u * nch;
            for (unsigned k = 0; k < nch; ++k) {
                uint64_t u = rd16(t + 4 * k), cs = rd16(t + 4 * k + 2);
                if (sr_rd(c, p, src, (size_t)(4 + cs)) != VG_OK) { sr_seterr(err, errlen, "forge: the archive does not read"); goto done; }
                int stored = u == cs;
                size_t on = 0, used = 0;
                uint64_t got = 0;
                char e2[256] = "";
                if (stored) memcpy(dec, src + 4, (size_t)cs);
                else if (lzt_lzo1x_split(src + 4, (size_t)cs, dec, 0, u, ops + 4, &on, &got, &used, e2, sizeof e2) || got != u || used != cs) {
                    sr_seterr(err, errlen, "forge: a chunk at %llu does not decode to its %llu bytes %s", (unsigned long long)p, (unsigned long long)u, e2); goto done;
                }
                const int keepck = rd32(src) != (uint32_t)adler32(0, src + 4, (uInt)cs);
                const uint32_t arg = (uint32_t)stored | (keepck ? 2u : 0u);
                const size_t rn = keepck ? 4 : 0;
                uint32_t used_arg = arg;
                int r = sr_check(b, sr_build_count(b), K3_CHUNK, arg, src, 4 + cs, dec, u, src, rn, err, errlen);
                if (r == 0 && !stored) { used_arg = arg | 4u; r = sr_check(b, sr_build_count(b), K3_CHUNK, used_arg, src, 4 + cs, dec, u, src, rn, err, errlen); }
                if (r < 0) goto done;
                if (!stored) ++nlzo;
                if (!r) {
                    if (stored) { sr_seterr(err, errlen, "forge: a stored chunk at %llu is not made again", (unsigned long long)p); goto done; }
                    ++ngap; gapbytes += cs;   /* (counted, then refused: no stream is kept) */
                } else {
                    if (!ngap && sr_put(b, K3_CHUNK, used_arg, 4 + cs, dec, u, src, rn, err, errlen) != VG_OK) goto done;
                    if (stored) ++nsto; else if (used_arg & 4) ++n8; else ++n8n;
                    if (keepck) ++nkept;
                }
                p += 4 + cs;
                made += u;
            }
        }
        if (made != e->us) { sr_seterr(err, errlen, "forge: a datafile's sections changed under the decode"); goto done; }
        pos = p;
    }
    if (ngap) {
        sr_seterr(err, errlen, "forge: %llu of %llu LZO1X chunks (%llu bytes) are made exactly by no encoder of version 3 (gaps: neither lzo999 level 8 "
                  "without nor with optimize); %llu by level 8 without optimize, %llu with it", (unsigned long long)ngap, (unsigned long long)nlzo,
                  (unsigned long long)gapbytes, (unsigned long long)n8n, (unsigned long long)n8);
        goto done;
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "forge: %llu plain datafiles, %llu LZO1X chunks by lzo999 level 8 without optimize, %llu with it, %llu stored chunks, %llu checksums kept",
                  (unsigned long long)nplain, (unsigned long long)n8n, (unsigned long long)n8, (unsigned long long)nsto, (unsigned long long)nkept);
done:
    sr_build_free(b);
    free(t); free(src); free(dec); free(ops);
    ffree(&a);
    return rc;
}

static uint64_t forge3_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP3, content, record, err, errlen); }
static void *forge3_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    sr_enc *e = sr_enc_open(&SP3, content, record, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, "forge: a FORGE/3 record keeps no bytes (it holds a kept segment)"); return NULL; }
    return e;
}

static int forge_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return forge_decode_v(c, 0, content, record, err, errlen); }
static int forge2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return forge_decode_v(c, 1, content, record, err, errlen); }
static uint64_t forge_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *forge_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static uint64_t forge2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP2, content, record, err, errlen); }
static void *forge2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP2, content, record, err, errlen); }
static int forge_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void forge_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t forge_record_kept(const vg_reader *record);
static uint64_t forge2_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_forge = {
    VG_PLUGIN_ABI, "FORGE", 1,
    "Ubisoft .forge version 25 (Assassin's Creed): datafiles' LZO1X chunks kept as their ops (no LZO compressor: GPL), their checksums derived",
    forge_recognise, forge_list, forge_decode, forge_encoded_size, forge_encoder_open, forge_encode, forge_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = forge_record_kept
};

const vg_plugin vg_plugin_forge2 = {
    VG_PLUGIN_ABI, "FORGE", 2,
    "Ubisoft .forge version 25 (Assassin's Creed): datafiles' LZO1X chunks by the LZ model (lzmodel.h), else their ops; checksums derived",
    forge_recognise, forge_list, forge2_decode, forge2_encoded_size, forge2_encoder_open, forge_encode, forge_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = forge2_record_kept
};

/* ---- record_kept (vgplugin.h): a CHUNK or CHUNKM segment keeps its ops or model body; a stored chunk's record (arg
 * bit 0) and a kept checksum (arg bit 1: 4 bytes) are layout ---- */
static uint64_t forge_kept_seg(const sr_seg *s, const vg_reader *record, const unsigned char *head, size_t head_n)
{
    (void)record; (void)head; (void)head_n;
    uint64_t ck = (s->arg & 2) ? 4 : 0;
    if (s->arg & 1) return 0;
    return s->r_n >= ck ? s->r_n - ck : UINT64_MAX;
}
static uint64_t forge_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 0, forge_kept_seg); }
static uint64_t forge2_record_kept(const vg_reader *record) { return sr_record_kept(&SP2, record, 0, forge_kept_seg); }

/* ---- arc-lzo8 (12-28): exact encoders only, no fallback; record_kept: a K3_CHUNK's record is at most its kept checksum
 * (layout), so nothing is kept ---- */
static uint64_t forge3_record_kept(const vg_reader *record) { return sr_record_kept(&SP3, record, 1u << (K3_CHUNK - SR_CODED), NULL); }

const vg_plugin vg_plugin_forge3 = {
    VG_PLUGIN_ABI, "FORGE", 3,
    "Ubisoft .forge version 25 (Assassin's Creed): datafiles' LZO1X chunks made exactly as lzo1x_999 level 8 makes them (lzo999 V8N, "
    "clean room); checksums derived; no fallback; record FORGE/3",
    forge_recognise, forge_list, forge3_decode, forge3_encoded_size, forge3_encoder_open, forge_encode, forge_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = forge3_record_kept
};
