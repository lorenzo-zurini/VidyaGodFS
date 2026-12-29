/* gaf.c - the GAF format plugin, version 1 (vgplugin.h): Cavedog's GAF animation files (Total Annihilation, 1997, and
 * Total Annihilation: Kingdoms, 1999: the anims, textures and fonts folders of their HPI archives). A GAF holds
 * many named entries (a unit's animation, a font, a set of textures), each a sequence of frames, each frame a picture of
 * 8-bit palette indices (or a stack of such pictures, its layers): an archive of pictures (USER 12-27: "two or more files
 * make an archive, of pictures"). A coded format over segrec.h. It reads no side inputs.
 *
 * THE FORMAT (little-endian; read from the files, as the community's GAF notes describe it).
 *   header: u32 0x00010100 (0 in two of Total Annihilation's own, TERRAIN.GAF and VISMASKS.GAF, an older tool's), u32
 *     the number of entries, u32 0; then that many u32 offsets of the entries.
 *   entry: u16 its number of frames, u16 1, u32 0, its name (32 bytes, NUL-padded); then per frame u32 the offset of
 *     the frame's header and u32 its duration.
 *   frame header (20 bytes read): u16 width, u16 height, i16 x and y offsets, u8 the transparent index, u8 compression
 *     (0 stored, 1 run-length coded), u16 its number of layers, u32 (unused), u32 the offset of its data. A frame of
 *     layers points at that many u32 offsets of layer headers (frame headers whose data are pictures); a frame without
 *     layers points at its picture. (Cavedog's tools write a fifth u32 after these 20 bytes, often garbage; some files,
 *     TA's TERRAIN.GAF and VISMASKS.GAF, pack the headers 20 bytes apart, so only the first 20 are this plugin's.)
 *   TAF (Kingdoms' 16-bit animations, the same layout): compression 4 (ARGB 4444) or 5 (ARGB 1555), width x height
 *     16-bit pixels stored as they are; their layer count is the byte at 10 (the byte after it 0 or 0xFF).
 *   picture, compression 0: width x height bytes. Compression 1: per row a u16 count of bytes and that many bytes of
 *     codes: a byte b with bit 0 set skips b >> 1 transparent pixels; with bit 1 set, the next byte repeated (b >> 2) + 1
 *     times; else (b >> 2) + 1 bytes copied. A row coded with no bytes is all transparent.
 *   Cavedog's writer lays the pictures (and layer tables) first, pads to 4 bytes, then the frame headers, then the
 *   entries; frames may share a picture (the same data offset), never part of one.
 *
 * THE RUN-LENGTH CODER (compression 1), found from the files (every row of every compressed picture of Total
 * Annihilation's totala1.hpi and Kingdoms' IPData.hpi, 878,404 rows, made again; the other archives in the report). Per
 * row: a row all transparent has no codes. Otherwise, from the left, with a literal run being gathered (at most 128
 * pixels before it is written; 0 when none is):
 *   - transparent pixels: the literal run is written, then their run (counted to 128 at most) as a skip; a run of 128 is
 *     written as skips of 127 and 1; trailing transparent pixels are skipped too;
 *   - another pixel: its run of equal pixels is counted to 128 at most; seen through the room left in the literal run
 *     (128 less its length), a run of 3 or more, or of 2 when no literal run is being gathered, is a REPEAT: the literal
 *     run is written, then the whole counted run as repeats of 64 and the rest (65 is 64 and 1); otherwise the pixel
 *     joins the literal run, which is written once it holds 128;
 *   - a literal run is written as copies of 64 pixels and the rest.
 *
 * CONTENT: every picture's pixels (width x height bytes, rows top down; a TAF's 2 bytes a pixel), in file order, each
 * once. MEMBERS: per frame
 * "<entry name>/<frame>" (its picture), per layer "<entry name>/<frame>/<layer>", frame and layer numbers from 0, padded
 * to the same width within the entry; frames sharing a picture are members over the same bytes. A compressed picture whose
 * codes do not decode (a code running past its row, or more pixels than the width): damaged as shipped, its codes kept
 * as they are as the member "<...>.rle" (stored, in the content).
 *
 * RECORD LAYOUT GAF/1 (segrec.h: blobs, table, head, trailer magic "VGGAF001"; no head). Segments in file order: SR_RAW
 * (the headers, entries, layer tables, padding: every byte that is no picture's), SR_STORED (a stored picture, or a
 * damaged one's codes), K_RLE (3; arg 0; record bytes: varints width, height, transparent index): a compressed picture
 * made again by the coder above from its pixels. A picture the coder does not make is refused (no fallback), and the
 * file with it. record_kept: 0 for every record of this layout.
 *
 * Seeking: every picture is a segment of its own (at most a few hundred KiB).
 * Bounds: a file of at most SR_MAX_SEG bytes (read whole); every offset and count checked against the file's size; at
 * most VG_MAX_MEMBERS frames and layers visited; layers nested at most 3 deep.
 */
#include "cutshort.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "gaf"
#define GAF_ID 0x00010100u
#define GAF_DEPTH 3
enum { K_RLE = SR_CODED };

static uint32_t le16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* ---- the run-length coder ------------------------------------------------------------------------------------------ */

/* one row's codes into out (room: 2 * w + 2 bytes is enough), their count returned */
static size_t rle_row(const unsigned char *px, uint32_t w, unsigned tr, unsigned char *out)
{
    uint32_t i = 0;
    size_t o = 0, lit_at = 0, lit = 0;   /* (the literal run: its pixels at px[lit_at], lit of them) */
    while (i < w && px[i] == tr) i++;
    if (i == w) return 0;   /* (all transparent: no codes) */
    i = 0;
#define FLUSH_LIT() do { size_t k_ = 0; while (k_ < lit) { size_t m_ = lit - k_ < 64 ? lit - k_ : 64; out[o++] = (unsigned char)((m_ - 1) << 2); \
                         memcpy(out + o, px + lit_at + k_, m_); o += m_; k_ += m_; } lit = 0; } while (0)
    while (i < w) {
        const unsigned v = px[i];
        uint32_t j = i;
        if (v == tr) {
            while (j < w && px[j] == tr && j - i < 128) j++;
            FLUSH_LIT();
            const uint32_t r = j - i;
            if (r == 128) { out[o++] = (unsigned char)(127u << 1 | 1u); out[o++] = (unsigned char)(1u << 1 | 1u); }
            else out[o++] = (unsigned char)(r << 1 | 1u);
            i = j;
            continue;
        }
        while (j < w && px[j] == v && j - i < 128) j++;
        uint32_t r = j - i;
        const uint32_t seen = r < 128 - lit ? r : (uint32_t)(128 - lit);
        if (seen >= 3 || (seen == 2 && lit == 0)) {
            FLUSH_LIT();
            while (r) { uint32_t k = r < 64 ? r : 64; out[o++] = (unsigned char)((k - 1) << 2 | 2u); out[o++] = (unsigned char)v; r -= k; }
            i = j;
            continue;
        }
        if (lit == 0) lit_at = i;
        lit++;
        i++;
        if (lit == 128) FLUSH_LIT();
    }
    FLUSH_LIT();
#undef FLUSH_LIT
    return o;
}

/* a picture's codes (h rows, each its u16 count and codes) into out (n bytes exactly): VG_OK, or VG_ERR when they are
 * not n bytes */
static int rle_make(const unsigned char *px, uint32_t w, uint32_t h, unsigned tr, unsigned char *out, uint64_t n)
{
    unsigned char *row = malloc(2 * (size_t)w + 2);
    if (!row) return VG_ERR;
    uint64_t o = 0;
    for (uint32_t y = 0; y < h; y++) {
        size_t k = rle_row(px + (size_t)y * w, w, tr, row);
        if (o + 2 + k > n || k > 0xFFFF) { free(row); return VG_ERR; }
        out[o] = (unsigned char)k; out[o + 1] = (unsigned char)(k >> 8);
        memcpy(out + o + 2, row, k);
        o += 2 + k;
    }
    free(row);
    return o == n ? VG_OK : VG_ERR;
}

/* a picture's codes d[0, n) decoded into px (w x h): 0 decoded; 1 damaged (a code past its row, more pixels than the
 * width, or rows not filling n) */
static int rle_decode(const unsigned char *d, uint64_t n, uint32_t w, uint32_t h, unsigned tr, unsigned char *px)
{
    uint64_t q = 0;
    for (uint32_t y = 0; y < h; y++) {
        if (q + 2 > n) return 1;
        const uint32_t L = le16(d + q);
        q += 2;
        if (L > n - q) return 1;
        const unsigned char *r = d + q, *e = d + q + L;
        unsigned char *o = px + (size_t)y * w;
        uint32_t x = 0;
        while (r < e) {
            const unsigned b = *r++;
            if (b & 1) {
                uint32_t k = b >> 1;
                if (k > w - x) return 1;
                memset(o + x, (int)tr, k); x += k;
            } else if (b & 2) {
                uint32_t k = (b >> 2) + 1;
                if (r >= e || k > w - x) return 1;
                memset(o + x, *r++, k); x += k;
            } else {
                uint32_t k = (b >> 2) + 1;
                if (k > (uint32_t)(e - r) || k > w - x) return 1;
                memcpy(o + x, r, k); r += k; x += k;
            }
        }
        memset(o + x, (int)tr, w - x);
        q += L;
    }
    return q == n ? 0 : 1;
}

/* ---- the file's structure ------------------------------------------------------------------------------------------ */

typedef struct region {
    uint64_t at, len;          /* its bytes of the file */
    uint32_t w, h;
    unsigned tr, comp;
    int damaged;               /* (compression 1) its codes do not decode: stored as they are */
    uint64_t c_at, c_n;        /* of the content */
} region;

typedef struct gref { char *path; size_t pn; uint64_t at; } gref;   /* a frame or layer: its member path, its picture */

typedef struct gaf {
    const unsigned char *d;
    uint64_t n;
    region *rg; size_t nrg, caprg;
    gref *rf; size_t nrf, caprf;
    uint64_t visits;
} gaf;

static void gaf_free(gaf *g)
{
    for (size_t i = 0; i < g->nrf; i++) free(g->rf[i].path);
    free(g->rf); free(g->rg);
    memset(g, 0, sizeof *g);
}

static int add_region(gaf *g, const region *r)
{
    if (g->nrg == g->caprg) {
        size_t c = g->caprg ? 2 * g->caprg : 64;
        region *t = realloc(g->rg, c * sizeof *t);
        if (!t) return -1;
        g->rg = t; g->caprg = c;
    }
    g->rg[g->nrg++] = *r;
    return 0;
}

static int add_ref(gaf *g, const char *path, size_t pn, uint64_t at)
{
    if (g->nrf == g->caprf) {
        size_t c = g->caprf ? 2 * g->caprf : 64;
        gref *t = realloc(g->rf, c * sizeof *t);
        if (!t) return -1;
        g->rf = t; g->caprf = c;
    }
    char *p = malloc(pn + 1);
    if (!p) return -1;
    memcpy(p, path, pn); p[pn] = 0;
    g->rf[g->nrf++] = (gref){ p, pn, at };
    return 0;
}

/* a frame (or layer) header at p: its picture, or its layers. -1 out of memory; -2 does not read (err set) */
static int visit(gaf *g, uint64_t p, int depth, char *path, size_t pn, uint64_t *cut, char *err, size_t errlen)
{
    if (++g->visits > VG_MAX_MEMBERS) { sr_seterr(err, errlen, WHO ": more frames than %u", VG_MAX_MEMBERS); return -2; }
    if (p > g->n || g->n - p < 20) { if (p + 20 > *cut) *cut = p + 20; sr_seterr(err, errlen, WHO ": a frame header past the file's end"); return -2; }
    const unsigned char *f = g->d + p;
    const uint32_t w = le16(f), h = le16(f + 2), comp = f[9];
    /* (a TAF's frames, compression 4 or 5: the layer count is the byte at 10; the byte after it is 0 or 0xFF) */
    const uint32_t nsub = comp == 4 || comp == 5 ? f[10] : le16(f + 10);
    const unsigned tr = f[8];
    const uint64_t at = le32(f + 16);
    if (nsub) {
        if (depth >= GAF_DEPTH) { sr_seterr(err, errlen, WHO ": layers nested deeper than %d", GAF_DEPTH); return -2; }
        if (at > g->n || (g->n - at) / 4 < nsub) { if (at + 4ull * nsub > *cut) *cut = at + 4ull * nsub; sr_seterr(err, errlen, WHO ": a frame's layer table past the file's end"); return -2; }
        int dig = 1;
        for (uint32_t t = nsub - 1; t >= 10; t /= 10) dig++;
        for (uint32_t k = 0; k < nsub; k++) {
            int m = snprintf(path + pn, 32, "/%0*u", dig, k);
            int r = visit(g, le32(g->d + at + 4ull * k), depth + 1, path, pn + (size_t)m, cut, err, errlen);
            if (r) return r;
        }
        return 0;
    }
    region R = { at, 0, w, h, tr, comp, 0, 0, 0 };
    if (comp == 0 || comp == 4 || comp == 5) {
        R.len = (uint64_t)w * h * (comp ? 2u : 1u);
        if (at > g->n || g->n - at < R.len) { if (at + R.len > *cut) *cut = at + R.len; sr_seterr(err, errlen, WHO ": a picture past the file's end"); return -2; }
    } else if (comp == 1) {
        uint64_t q = at;
        for (uint32_t y = 0; y < h; y++) {
            if (q > g->n || g->n - q < 2) { if (q + 2 > *cut) *cut = q + 2; sr_seterr(err, errlen, WHO ": a picture's rows past the file's end"); return -2; }
            q += 2 + le16(g->d + q);
        }
        if (q > g->n) { if (q > *cut) *cut = q; sr_seterr(err, errlen, WHO ": a picture's rows past the file's end"); return -2; }
        R.len = q - at;
    } else { sr_seterr(err, errlen, WHO ": a picture of compression %u, which this version does not read", comp); return -2; }
    if (add_region(g, &R) || add_ref(g, path, pn, at)) return -1;
    return 0;
}

static int cmp_region(const void *a, const void *b)
{
    const region *x = a, *y = b;
    return x->at < y->at ? -1 : x->at > y->at;
}

/* the structure of d[0, n): regions sorted, deduplicated and checked, damage found, content offsets given */
static int gaf_parse(gaf *g, const unsigned char *d, uint64_t n, char *err, size_t errlen)
{
    memset(g, 0, sizeof *g);
    g->d = d; g->n = n;
    uint64_t cut = 0;
    if (n < 12 || (le32(d) != GAF_ID && le32(d) != 0) || le32(d + 8) != 0) { sr_seterr(err, errlen, WHO ": not a GAF file (its version 0x00010100 or 0)"); return VG_ERR; }
    const uint64_t ne = le32(d + 4);
    if (ne == 0 || (n - 12) / 4 < ne) { vg_cut_short(err, errlen, 12 + 4 * ne, n); return VG_ERR; }
    char path[64 + 32 * (GAF_DEPTH + 1)];
    for (uint64_t e = 0; e < ne; e++) {
        const uint64_t ea = le32(d + 12 + 4 * e);
        if (ea > n || n - ea < 40) { vg_cut_short(err, errlen, ea + 40, n); gaf_free(g); return VG_ERR; }
        const uint32_t nf = le16(d + ea);
        if ((n - ea - 40) / 8 < nf) { vg_cut_short(err, errlen, ea + 40 + 8ull * nf, n); gaf_free(g); return VG_ERR; }
        size_t pn = 0;
        while (pn < 32 && d[ea + 8 + pn]) pn++;
        if (pn == 0) { memcpy(path, "%00", 3); pn = 3; }   /* (an entry with no name) */
        else memcpy(path, d + ea + 8, pn);
        int dig = 1;
        for (uint32_t t = nf ? nf - 1 : 0; t >= 10; t /= 10) dig++;
        for (uint32_t k = 0; k < nf; k++) {
            int m = snprintf(path + pn, 32, "/%0*u", dig, k);
            int r = visit(g, le32(d + ea + 40 + 8ull * k), 0, path, pn + (size_t)m, &cut, err, errlen);
            if (r == -1) { sr_seterr(err, errlen, WHO ": out of memory"); gaf_free(g); return VG_ERR; }
            if (r) {
                if (cut > n) vg_cut_short(err, errlen, cut, n);
                gaf_free(g);
                return VG_ERR;
            }
        }
    }
    /* the pictures in file order, each once: a picture shared by frames must be read alike by all of them; none may
     * overlap another */
    qsort(g->rg, g->nrg, sizeof *g->rg, cmp_region);
    size_t k = 0;
    for (size_t i = 0; i < g->nrg; i++) {
        if (k && g->rg[k - 1].at == g->rg[i].at) {
            const region *a = &g->rg[k - 1], *b = &g->rg[i];
            if (a->len != b->len || a->w != b->w || a->h != b->h || a->comp != b->comp || (a->comp == 1 && a->tr != b->tr)) {
                sr_seterr(err, errlen, WHO ": frames read the picture at %llu two ways", (unsigned long long)a->at);
                gaf_free(g);
                return VG_ERR;
            }
            continue;
        }
        if (k && g->rg[k - 1].at + g->rg[k - 1].len > g->rg[i].at && g->rg[i].len) {
            sr_seterr(err, errlen, WHO ": the pictures at %llu and %llu overlap", (unsigned long long)g->rg[k - 1].at, (unsigned long long)g->rg[i].at);
            gaf_free(g);
            return VG_ERR;
        }
        g->rg[k++] = g->rg[i];
    }
    g->nrg = k;
    uint64_t c = 0, big = 0;
    for (size_t i = 0; i < g->nrg; i++) {
        region *r = &g->rg[i];
        if ((uint64_t)r->w * r->h > big) big = (uint64_t)r->w * r->h;
    }
    unsigned char *px = malloc(big ? (size_t)big : 1);
    if (!px) { sr_seterr(err, errlen, WHO ": out of memory"); gaf_free(g); return VG_ERR; }
    for (size_t i = 0; i < g->nrg; i++) {
        region *r = &g->rg[i];
        if (r->comp == 1) r->damaged = rle_decode(d + r->at, r->len, r->w, r->h, r->tr, px);
        r->c_at = c;
        r->c_n = r->comp == 1 && !r->damaged ? (uint64_t)r->w * r->h : r->len;
        c += r->c_n;
    }
    free(px);
    return VG_OK;
}

static const region *find_region(const gaf *g, uint64_t at)
{
    size_t lo = 0, hi = g->nrg;
    while (lo < hi) {
        size_t m = lo + (hi - lo) / 2;
        if (g->rg[m].at < at) lo = m + 1;
        else hi = m;
    }
    return lo < g->nrg && g->rg[lo].at == at ? &g->rg[lo] : NULL;
}

/* the whole file, read (at most SR_MAX_SEG bytes) */
static unsigned char *slurp(const vg_reader *c, char *err, size_t errlen)
{
    if (c->size > SR_MAX_SEG) { sr_seterr(err, errlen, WHO ": a file over %u bytes", SR_MAX_SEG); return NULL; }
    unsigned char *d = malloc(c->size ? (size_t)c->size : 1);
    if (!d) { sr_seterr(err, errlen, WHO ": out of memory"); return NULL; }
    if (c->size && sr_rd(c, 0, d, (size_t)c->size) != VG_OK) { free(d); sr_seterr(err, errlen, WHO ": the file does not read"); return NULL; }
    return d;
}

/* ---- segrec -------------------------------------------------------------------------------------------------------- */

static int rec_params(const unsigned char *rec, uint64_t r_n, uint64_t *w, uint64_t *h, uint64_t *tr)
{
    size_t i = 0;
    if (sr_get_v(rec, (size_t)r_n, &i, w) || sr_get_v(rec, (size_t)r_n, &i, h) || sr_get_v(rec, (size_t)r_n, &i, tr)) return -1;
    return i == r_n && *w <= 0xFFFF && *h <= 0xFFFF && *tr <= 255 ? 0 : -1;
}

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_RLE || s->arg != 0 || s->r_n < 3 || s->r_n > 8) { sr_seterr(err, errlen, WHO ": a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    uint64_t w, h, tr;
    if (rec_params(rec, s->r_n, &w, &h, &tr) || s->c_n != w * h) { sr_seterr(err, errlen, WHO ": a picture's parameters do not read"); return VG_ERR; }
    if (rle_make(content, (uint32_t)w, (uint32_t)h, (unsigned)tr, out, s->n) != VG_OK) { sr_seterr(err, errlen, WHO ": the picture's codes are not made again"); return VG_ERR; }
    return VG_OK;
}

static const sr_plugin SP = { WHO, { 'V', 'G', 'G', 'A', 'F', '0', '0', '1' }, 1, gen, NULL, NULL, g_check };

/* ---- the plugin ---------------------------------------------------------------------------------------------------- */

static int gaf_recognise(const vg_reader *c)
{
    /* the header, and the first entry's two fixed fields (u16 1, u32 0) */
    unsigned char h[16], e[8];
    if (c->size < 16 || sr_rd(c, 0, h, 16) != VG_OK) return 0;
    const uint64_t ne = le32(h + 4), e0 = le32(h + 12);
    if ((le32(h) != GAF_ID && le32(h) != 0) || le32(h + 8) != 0 || ne < 1 || ne > (c->size - 12) / 4 || e0 < 12 + 4 * ne || e0 > c->size - 40)
        return 0;
    return sr_rd(c, e0, e, 8) == VG_OK && le16(e + 2) == 1 && le32(e + 4) == 0;
}

static int gaf_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (err && errlen) err[0] = 0;
    unsigned char *d = slurp(c, err, errlen);
    if (!d) return VG_ERR;
    gaf g;
    int rc = gaf_parse(&g, d, c->size, err, errlen);
    if (rc != VG_OK) { free(d); return rc; }
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, WHO ": out of memory"); rc = VG_ERR; }
    for (size_t i = 0; rc == VG_OK && i < g.nrf; i++) {
        const region *r = find_region(&g, g.rf[i].at);
        if (!r) { sr_seterr(err, errlen, WHO ": a frame without its picture"); rc = VG_ERR; break; }
        if (r->damaged) {
            char *p = malloc(g.rf[i].pn + 5);
            if (!p) { sr_seterr(err, errlen, WHO ": out of memory"); rc = VG_ERR; break; }
            memcpy(p, g.rf[i].path, g.rf[i].pn); memcpy(p + g.rf[i].pn, ".rle", 4);
            rc = sr_list_add(l, (const unsigned char *)p, g.rf[i].pn + 4, r->c_at, r->c_n, err, errlen);
            free(p);
        } else rc = sr_list_add(l, (const unsigned char *)g.rf[i].path, g.rf[i].pn, r->c_at, r->c_n, err, errlen);
    }
    if (rc == VG_OK) rc = sr_list_emit(l, fn, user, err, errlen);
    sr_list_free(l);
    gaf_free(&g);
    free(d);
    return rc;
}

static int gaf_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (err && errlen) err[0] = 0;
    unsigned char *d = slurp(c, err, errlen);
    if (!d) return VG_ERR;
    gaf g;
    int rc = gaf_parse(&g, d, c->size, err, errlen);
    if (rc != VG_OK) { free(d); return rc; }
    rc = VG_ERR;
    uint64_t big = 1;
    for (size_t i = 0; i < g.nrg; i++) if ((uint64_t)g.rg[i].w * g.rg[i].h > big) big = (uint64_t)g.rg[i].w * g.rg[i].h;
    unsigned char *px = malloc((size_t)big);
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    if (!px) { sr_seterr(err, errlen, WHO ": out of memory"); goto done; }
    uint64_t at = 0;
    for (size_t i = 0; i < g.nrg; i++) {
        const region *r = &g.rg[i];
        if (!r->len) continue;
        if (r->at > at && sr_raw(b, c, at, r->at - at, err, errlen) != VG_OK) goto done;
        if (r->comp != 1 || r->damaged) {
            if (sr_stored(b, c, r->at, r->len, err, errlen) != VG_OK) goto done;
        } else {
            unsigned char rec[16];
            size_t rn = sr_put_v(rec, r->w);
            rn += sr_put_v(rec + rn, r->h);
            rn += sr_put_v(rec + rn, r->tr);
            if (rle_decode(d + r->at, r->len, r->w, r->h, r->tr, px)) { sr_seterr(err, errlen, WHO ": a picture does not decode"); goto done; }
            int k = sr_check(b, sr_build_count(b), K_RLE, 0, d + r->at, r->len, px, r->c_n, rec, rn, err, errlen);
            if (k < 0) goto done;
            if (!k) {
                sr_seterr(err, errlen, WHO ": the picture at %llu (%ux%u) is not coded as Cavedog's coder codes it: no coder here makes it again", (unsigned long long)r->at, r->w, r->h);
                goto done;
            }
            if (sr_put(b, K_RLE, 0, r->len, px, r->c_n, rec, rn, err, errlen) != VG_OK) goto done;
        }
        at = r->at + r->len;
    }
    if (at < c->size && sr_raw(b, c, at, c->size - at, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
done:
    sr_build_free(b);
    free(px);
    gaf_free(&g);
    free(d);
    return rc;
}

static uint64_t gaf_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *gaf_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    sr_enc *e = sr_enc_open(&SP, content, record, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, WHO ": a record with kept segments, which version 1 never writes"); return NULL; }
    return e;
}
static int gaf_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void gaf_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): RAW and STORED segments are layout and content, K_RLE's record bytes are three parameters:
 * 0 for every record of this layout; SR_KEEP is never written (and counted if met) */
static uint64_t gaf_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 1u, NULL); }

/* ---- arc-misc5 (12-29): Cavedog's GAF ---- */
const vg_plugin vg_plugin_gaf = {
    VG_PLUGIN_ABI, "GAF", 1,
    "Cavedog GAF and TAF animation files (Total Annihilation, Kingdoms): every frame's picture a member, stored or made "
    "again by Cavedog's run-length coder; record GAF/1",
    gaf_recognise, gaf_list, gaf_decode, gaf_encoded_size, gaf_encoder_open, gaf_encode, gaf_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = gaf_record_kept
};
