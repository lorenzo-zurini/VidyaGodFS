/* gzip.c - the GZIP format plugin, versions 1 and 2 (vgplugin.h): gzip files (RFC 1952), one member or several back to back,
 * their content the decoded bytes of all of them as one file. It reads no side inputs.
 *
 * THE FORMAT. A gzip file is MEMBERS back to back. A member is a header (1F 8B, method 8, a flag byte, MTIME, XFL, OS;
 * then, as its flags say, FEXTRA: a 16-bit length and that many bytes, FNAME and FCOMMENT: bytes up to a NUL, FHCRC: two
 * bytes), one raw deflate stream, and a trailer (the CRC-32 and the size mod 2^32 of the member's decoded bytes).
 * Writers that flush and never finish leave OPEN members, and this plugin reads them too: a deflate stream that ends after
 * a block that is not the last one, at a byte boundary (zlib's Z_SYNC_FLUSH or Z_FULL_FLUSH leaves one), with no trailer,
 * the next member's header (or the file's end) right after it. 11 bit studios' Frostpunk keeps its macOS data files so:
 * thousands of open members, each one zlib call (level 6) ended by a sync flush. Whatever follows the last member (bytes
 * that do not start a member that reads: zeros, junk) is the TAIL.
 *
 * Where a stream ends: an inflate walks it block by block; it ends at its last block's end (a FINISHED member), or else
 * at the first byte boundary between two blocks that the bytes 1F 8B 08 follow (no deflate block begins with 1F: its type
 * would be 3); when it runs into the file's end or into bytes that do not inflate first, at the last byte boundary
 * between two blocks before them (an OPEN member; none: the member does not read). LIST needs these ends (the decoded
 * size is in no header), so it inflates every stream once, writing nothing.
 *
 * CONTENT: the members' decoded bytes back to back. One member: the file named by the first gzip member's FNAME (its part
 * after the last '/' or '\', arcnames.h's rules; "data" when there is no FNAME or it leaves nothing), the whole content.
 *
 * Each deflate stream is a UNIT (deflate.h): the zlib family's setting when zlib makes it again (zfamily.h), its tokens
 * otherwise (the per-block fallback). An open stream is given to the unit as itself followed by the two bytes 03 00 (an
 * empty last block with the fixed codes: what zlib's deflate makes when Z_FINISH follows a flush), so that it is a whole
 * deflate stream; the encoder gives only its own bytes, never those two.
 *
 * RECORD: per member, in order: its header's bytes (unless they are the previous member's header's bytes), its unit, its
 * trailer's 8 bytes (only when they are not the CRC-32 and size of its decoded bytes); then the tail's bytes (unless
 * all zeros); then the INDEX, all varints: the number of members; per member its header mode (0: the previous member's
 * header, 1: its bytes in the record) and header length, its stream's bytes in the file, its decoded bytes, its trailer
 * mode (0: made from the content, 1: its bytes in the record, 2: none: an open member, or a finished one the file ends
 * before its trailer; then the file's last bytes are the tail), its unit's bytes and its unit's checkpoints (deflate.h,
 * written as ZIP 2 writes them); then the tail's length and mode (0 zeros, 1 its bytes in the record); then a 40-byte
 * trailer: "VGGZIPR1", the file's size, the content's size, where the index begins and how long it is.
 *
 * Decode checks itself: every unit is made again bit for bit by vgu_decode; a header kept as the previous one's is compared
 * with it, a trailer made from the content with the CRC-32 and size of the bytes decode wrote, a tail kept as zeros is
 * zeros; and the index is read back as an encoder reads it, every place it gives (each member's, header's, unit's, raw
 * trailer's and content's, the tail's) the one decode wrote.
 *
 * VERSION 2 (arc-7zdeflate, 12-28: "no fallbacks"). It lists, walks and decodes members as version 1 does, with every
 * exact path of version 1 (the zlib family with zlib 1.0's engines and the end-of-content flush, open members, headers
 * kept as the previous member's, trailers made from the content, the tail) and one more: a stream 7-Zip's Deflate made
 * (7z -tgzip at -mx5, -mx7, -mx9 or -mx1), made again exactly from its content and four parameters (deflate.h's unit
 * kind 5, d7zx.h). A stream neither makes is refused, and with it the file: version 2 keeps no tokens (vgu_decode_exact_7z).
 * Its record, layout GZIP/2, is version 1's with the trailer "VGGZIPR2", every unit a family unit or a 7-Zip unit, and
 * no checkpoints (each member's count is 0). Version 2 closes only GZIP/2 records, version 1 only GZIP/1 records.
 * Seeking: a family stream is made again by zlib from the nearest of up to 16 states its cursor keeps; a 7-Zip stream
 * from its start, or from the nearest of up to 16 copies of its encoder's state its cursor keeps (in memory, never in
 * the record): there is no restart point inside a stream in the record.
 *
 * Bounds: a header's FNAME or FCOMMENT at most 64 KiB, at most 2^26 members, a stream's decoded bytes
 * at most 1032 times its own plus 258 (deflate's most). Recognised: 1F 8B 08, a flag byte with bits 5-7 clear, in a file
 * of at least 12 bytes.
 */
#include "deflate.h"
#include "arcnames.h"
#include "vgplugin.h"
#include "zfamily.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define GZ_MAX_MEMBERS (1u << 26)
#define GZ_STR_MAX 65536u
#define GZ_HDR_MAX (10u + 2u + 65535u + 2u * (GZ_STR_MAX + 1u) + 2u)
#define TRAILER 40
#define BUFN (1u << 20)
static const unsigned char MAGIC[8] = { 'V', 'G', 'G', 'Z', 'I', 'P', 'R', '1' };
static const unsigned char MAGIC2[8] = { 'V', 'G', 'G', 'Z', 'I', 'P', 'R', '2' };
static const unsigned char MAGIC3[8] = { 'V', 'G', 'G', 'Z', 'I', 'P', 'R', '3' };   /* (arc-deflatezoo: GZIP/3) */
static const unsigned char FINAL_BLOCK[2] = { 0x03, 0x00 };

enum { TR_MADE = 0, TR_RAW = 1, TR_NONE = 2 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const unsigned char *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static void wr32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* ---- the members ---------------------------------------------------------------------------------------------------- */

typedef struct gmem {
    uint64_t at, hdr_n, used, usize;     /* the member at `at`: its header's bytes, its stream's, its decoded bytes */
    uint8_t open, trailer;               /* open: no last block (the unit gets 03 00 after it); trailer: TR_* */
    uint8_t hdr_same;                    /* its header is the previous member's header, byte for byte */
    uint32_t crc;                        /* (walk) the trailer's CRC-32 and size as the file has them */
    uint32_t isize;
} gmem;

typedef struct gwalk {
    gmem *m;
    uint64_t n, cap;
    uint64_t tail_at, content_size;
    char *name;                          /* the first member's FNAME (NUL-terminated), or NULL */
    size_t name_n;
} gwalk;

static void gwalk_free(gwalk *w) { free(w->m); free(w->name); memset(w, 0, sizeof *w); }

/* The header at `at`: its length. 0: no header that reads there. FNAME (the first one) copied into *name when asked. */
static uint64_t parse_header(const vg_reader *c, uint64_t at, unsigned char *buf, char **name, size_t *name_n)
{
    unsigned char h[10];
    if (rd(c, at, h, 10) != VG_OK || h[0] != 0x1f || h[1] != 0x8b || h[2] != 8 || (h[3] & 0xe0)) return 0;
    uint64_t p = at + 10;
    if (h[3] & 4) {
        unsigned char x[2];
        if (rd(c, p, x, 2) != VG_OK) return 0;
        p += 2 + (uint64_t)(x[0] | x[1] << 8);
        if (p > c->size) return 0;
    }
    for (int k = 0; k < 2; ++k) {
        if (!(h[3] & (k == 0 ? 8 : 16))) continue;
        uint64_t left = c->size - p, lim = left < GZ_STR_MAX + 1 ? left : GZ_STR_MAX + 1, q = 0;
        int found = 0;
        while (q < lim && !found) {
            size_t m = lim - q < 4096 ? (size_t)(lim - q) : 4096;
            if (rd(c, p + q, buf, m) != VG_OK) return 0;
            for (size_t i = 0; i < m; ++i) if (buf[i] == 0) { q += i; found = 1; break; }
            if (!found) q += m;
        }
        if (!found) return 0;
        if (k == 0 && name && !*name) {
            *name = malloc((size_t)q + 1);
            if (*name && rd(c, p, *name, (size_t)q) == VG_OK) { (*name)[q] = 0; *name_n = (size_t)q; }
            else { free(*name); *name = NULL; }
        }
        p += q + 1;
    }
    if (h[3] & 2) p += 2;
    if (p >= c->size) return 0;   /* a header with no stream after it */
    return p - at;
}

/* Where the deflate stream at `at` ends (module comment). 0: it reads (*used, *usize, *open set); -1: it does not. */
static int stream_end(const vg_reader *c, uint64_t at, unsigned char *in, unsigned char *out, uint64_t *used, uint64_t *usize, int *open)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    if (inflateInit2(&z, -15) != Z_OK) return -1;
    uint64_t pos = at, cand_in = 0, cand_out = 0, tin = 0, tout = 0;
    int have_cand = 0, rc = -1;
    for (;;) {
        if (z.avail_in == 0 && pos < c->size) {
            size_t k = c->size - pos < BUFN ? (size_t)(c->size - pos) : BUFN;
            if (rd(c, pos, in, k) != VG_OK) break;
            z.next_in = in;
            z.avail_in = (uInt)k;
            pos += k;
        }
        uInt before_in = z.avail_in;
        z.next_out = out;
        z.avail_out = 65536;
        int r = inflate(&z, Z_BLOCK);
        tin += before_in - z.avail_in;
        tout += 65536 - z.avail_out;
        if (r == Z_STREAM_END) { *used = tin; *usize = tout; *open = 0; rc = 0; break; }
        if (r != Z_OK && r != Z_BUF_ERROR) break;                       /* bytes that do not inflate */
        if (r == Z_BUF_ERROR && z.avail_in == 0 && pos >= c->size) break;  /* the file's end */
        if ((z.data_type & 128) && !(z.data_type & 64) && (z.data_type & 7) == 0 && tin > 0) {
            /* a byte boundary between two blocks */
            have_cand = 1;
            cand_in = tin;
            cand_out = tout;
            unsigned char nx[3];
            uint64_t q = at + tin;
            if (q == c->size || (rd(c, q, nx, 3) == VG_OK && nx[0] == 0x1f && nx[1] == 0x8b && nx[2] == 8)) {
                *used = tin; *usize = tout; *open = 1; rc = 0; have_cand = 0; break;
            }
        }
    }
    if (rc != 0 && have_cand) { *used = cand_in; *usize = cand_out; *open = 1; rc = 0; }
    inflateEnd(&z);
    return rc;
}

/* The members of the file (and its tail), the way list and decode both see them. */
static int walk(const vg_reader *c, gwalk *w, char *err, size_t errlen)
{
    memset(w, 0, sizeof *w);
    unsigned char *in = malloc(BUFN), *out = malloc(65536);
    if (!in || !out) { free(in); free(out); seterr(err, errlen, "gzip: out of memory"); return VG_ERR; }
    uint64_t pos = 0, total = 0;
    int rc = VG_OK;
    while (pos < c->size) {
        uint64_t hn = parse_header(c, pos, in, w->n == 0 ? &w->name : NULL, &w->name_n);
        uint64_t used = 0, usize = 0;
        int open = 0;
        if (!hn || stream_end(c, pos + hn, in, out, &used, &usize, &open) != 0) {
            if (w->n == 0) { seterr(err, errlen, "gzip: its first member does not read"); rc = VG_ERR; }
            break;
        }
        if (usize > used * 1032 + 258) { seterr(err, errlen, "gzip: a stream inflates to more than deflate can make"); rc = VG_ERR; break; }
        if (w->n == GZ_MAX_MEMBERS) { seterr(err, errlen, "gzip: more than %u members", GZ_MAX_MEMBERS); rc = VG_ERR; break; }
        if (w->n == w->cap) {
            uint64_t cap = w->cap ? w->cap * 2 : 64;
            gmem *q = realloc(w->m, (size_t)cap * sizeof *q);
            if (!q) { seterr(err, errlen, "gzip: out of memory"); rc = VG_ERR; break; }
            w->m = q;
            w->cap = cap;
        }
        gmem *g = &w->m[w->n++];
        memset(g, 0, sizeof *g);
        g->at = pos;
        g->hdr_n = hn;
        g->used = used;
        g->usize = usize;
        g->open = (uint8_t)open;
        total += usize;
        pos += hn + used;
        if (open) { g->trailer = TR_NONE; continue; }
        unsigned char t[8];
        if (c->size - pos < 8 || rd(c, pos, t, 8) != VG_OK) { g->trailer = TR_NONE; break; }
        g->trailer = TR_RAW;   /* decode makes it TR_MADE when the content gives these bytes */
        g->crc = rd32(t);
        g->isize = rd32(t + 4);
        pos += 8;
    }
    free(in);
    free(out);
    if (rc != VG_OK) { gwalk_free(w); return VG_ERR; }
    w->tail_at = pos;
    w->content_size = total;
    return VG_OK;
}

/* the member's file name: FNAME's last part, else "data" */
static void member_name(const gwalk *w, const unsigned char **p, size_t *n)
{
    *p = (const unsigned char *)"data";
    *n = 4;
    if (!w->name) return;
    size_t s = 0;
    for (size_t i = 0; i < w->name_n; ++i) if (w->name[i] == '/' || w->name[i] == '\\') s = i + 1;
    if (s < w->name_n) { *p = (const unsigned char *)w->name + s; *n = w->name_n - s; }
}

static int gzip_recognise(const vg_reader *c)
{
    unsigned char h[4];
    if (c->size < 12 || c->read(c->ctx, 0, h, 4) != VG_OK) return 0;
    return h[0] == 0x1f && h[1] == 0x8b && h[2] == 8 && !(h[3] & 0xe0);
}

static int gzip_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (!gzip_recognise(c)) { seterr(err, errlen, "gzip: not a gzip file"); return VG_ERR; }
    gwalk w;
    if (walk(c, &w, err, errlen) != VG_OK) return VG_ERR;
    vgarc_entry e;
    memset(&e, 0, sizeof e);
    member_name(&w, &e.name, &e.name_n);
    e.at = 0;
    e.n = w.content_size;
    int r = vgarc_emit(&e, 1, VGARC_FLAT, VG_IN_CONTENT, "gzip", fn, user, err, errlen);
    gwalk_free(&w);
    return r;
}

/* ---- the index ------------------------------------------------------------------------------------------------------ */

typedef struct gx {               /* a member as the encoder sees it */
    uint64_t at, hdr_n, used, usize;
    uint8_t hdr_mode, trailer, open;
    uint64_t hdr_rec;             /* its header's bytes in the record (its own, or the member's whose they are) */
    uint64_t unit_at, unit_n;     /* its unit in the record */
    uint64_t tr_rec;              /* TR_RAW: its trailer's bytes in the record */
    uint64_t content_at;
    uint32_t crc;                 /* TR_MADE: the CRC-32 of its decoded bytes (filled when first needed) */
    uint8_t crc_known;
    uint64_t cp_first, cp_count;
} gx;

typedef struct gindex {
    uint64_t container_size, content_size, n, ncp, index_at, index_n;
    uint64_t tail_at, tail_n, tail_rec;
    uint8_t tail_mode;
    gx *m;
    vgd_checkpoint *cp;
} gindex;

typedef struct vbuf { unsigned char *p; size_t n, cap; int oom; } vbuf;
static void vb_put(vbuf *b, const void *d, size_t n)
{
    if (b->oom || !n) return;
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap : 4096;
        while (c < b->n + n) c *= 2;
        unsigned char *q = realloc(b->p, c);
        if (!q) { b->oom = 1; return; }
        b->p = q;
        b->cap = c;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
static void vb_u8(vbuf *b, unsigned v) { unsigned char c = (unsigned char)v; vb_put(b, &c, 1); }
static void vb_v(vbuf *b, uint64_t v)
{
    unsigned char t[10];
    size_t n = 0;
    do { t[n] = (unsigned char)(v & 0x7f); v >>= 7; if (v) t[n] |= 0x80; n++; } while (v);
    vb_put(b, t, n);
}

static int iv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (*i >= n) return -1;
        unsigned b = p[(*i)++];
        if (s == 63 && (b & 0x7e)) return -1;
        *v |= (uint64_t)(b & 0x7f) << s;
        if (!(b & 0x80)) return 0;
    }
    return -1;
}

static int addto(uint64_t *v, uint64_t d, uint64_t lim) { if (*v > lim || d > lim - *v) return -1; *v += d; return 0; }

static void put_index(vbuf *b, const gx *m, uint64_t n, const vgd_checkpoint *cp, uint64_t tail_n, uint8_t tail_mode,
                      uint64_t container_size, uint64_t content_size, uint64_t index_at, int ver)
{
    size_t start = b->n;
    vb_v(b, n);
    for (uint64_t i = 0; i < n; ++i) {
        const gx *g = &m[i];
        vb_v(b, g->hdr_mode); vb_v(b, g->hdr_n); vb_v(b, g->used); vb_v(b, g->usize); vb_v(b, g->trailer); vb_v(b, g->open);
        vb_v(b, g->unit_n); vb_v(b, g->cp_count);
        vgd_checkpoint prev = { 0, 0, (g->unit_at + 1) * 8, 0, 0, 0, 0 };
        for (uint64_t k = 0; k < g->cp_count; ++k) {
            const vgd_checkpoint *c = &cp[g->cp_first + k];
            vb_v(b, c->obit - prev.obit); vb_v(b, c->cpos - prev.cpos); vb_v(b, c->rbit - prev.rbit);
            vb_v(b, c->mode == VGD_IN_DYNAMIC ? c->rbit - c->hbit : 0);
            vb_u8(b, (unsigned)(c->mode | c->final << 2)); vb_u8(b, c->partial);
            prev = *c;
        }
    }
    vb_v(b, tail_n);
    vb_v(b, tail_mode);
    unsigned char t[TRAILER];
    memcpy(t, ver >= 3 ? MAGIC3 : ver >= 2 ? MAGIC2 : MAGIC, 8);
    wr64(t + 8, container_size); wr64(t + 16, content_size); wr64(t + 24, index_at); wr64(t + 32, b->n - start);
    vb_put(b, t, TRAILER);
}

static int read_trailer(const vg_reader *record, gindex *x, int ver, char *err, size_t errlen)
{
    unsigned char t[TRAILER];
    memset(x, 0, sizeof *x);
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, ver >= 3 ? MAGIC3 : ver >= 2 ? MAGIC2 : MAGIC, 8) != 0) {
        seterr(err, errlen, "gzip: the record is not a GZIP %d record", ver); return VG_ERR;
    }
    x->container_size = rd64(t + 8); x->content_size = rd64(t + 16); x->index_at = rd64(t + 24); x->index_n = rd64(t + 32);
    if (x->index_at > record->size - TRAILER || x->index_n != record->size - TRAILER - x->index_at) {
        seterr(err, errlen, "gzip: the record's index does not fit it"); return VG_ERR;
    }
    return VG_OK;
}

static void free_index(gindex *x) { free(x->m); free(x->cp); x->m = NULL; x->cp = NULL; }

/* the index, every number checked against the others and the sizes before an encoder uses it */
static int load_index(const vg_reader *record, uint64_t content_size, gindex *x, int ver, char *err, size_t errlen)
{
    if (read_trailer(record, x, ver, err, errlen) != VG_OK) return VG_ERR;
    if (x->content_size != content_size) { seterr(err, errlen, "gzip: the content is not the size its record says"); return VG_ERR; }
    unsigned char *b = malloc(x->index_n ? (size_t)x->index_n : 1);
    if (!b || rd(record, x->index_at, b, (size_t)x->index_n) != VG_OK) { free(b); seterr(err, errlen, "gzip: the record's index does not read"); return VG_ERR; }
    size_t i = 0, n = (size_t)x->index_n;
    uint64_t nm;
    /* a member takes at least 8 index bytes and 12 of the file */
    int bad = iv(b, n, &i, &nm) || nm > n / 8 || nm > x->container_size / 12 + 1;
    if (!bad) {
        x->m = calloc(nm ? (size_t)nm : 1, sizeof *x->m);
        x->cp = calloc(n / 6 + 1, sizeof *x->cp);
        if (!x->m || !x->cp) { free(b); seterr(err, errlen, "gzip: out of memory"); return VG_ERR; }
        x->n = nm;
    }
    uint64_t at = 0, cat = 0, rat = 0, cps = 0, last_hdr_rec = 0, last_hdr_n = 0;
    for (uint64_t k = 0; !bad && k < nm; ++k) {
        gx *g = &x->m[k];
        uint64_t hm, tr, op, ncp;
        if (iv(b, n, &i, &hm) || iv(b, n, &i, &g->hdr_n) || iv(b, n, &i, &g->used) || iv(b, n, &i, &g->usize) || iv(b, n, &i, &tr) ||
            iv(b, n, &i, &op) || iv(b, n, &i, &g->unit_n) || iv(b, n, &i, &ncp)) { bad = 1; break; }
        if (hm > 1 || tr > TR_NONE || op > 1 || (hm == 0 && (k == 0 || g->hdr_n != last_hdr_n)) || g->hdr_n < 10 || g->hdr_n > GZ_HDR_MAX ||
            g->used == 0 || (op && tr != TR_NONE) || ncp > n / 6 + 1 - cps || (ver >= 2 && ncp)) { bad = 1; break; }
        g->hdr_mode = (uint8_t)hm; g->trailer = (uint8_t)tr; g->open = (uint8_t)op;
        g->at = at;
        g->content_at = cat;
        if (hm) { g->hdr_rec = rat; if (addto(&rat, g->hdr_n, x->index_at)) { bad = 1; break; } last_hdr_rec = g->hdr_rec; last_hdr_n = g->hdr_n; }
        else g->hdr_rec = last_hdr_rec;
        g->unit_at = rat;
        if (g->unit_n < 1 || addto(&rat, g->unit_n, x->index_at)) { bad = 1; break; }
        if (tr == TR_RAW) { g->tr_rec = rat; if (addto(&rat, 8, x->index_at)) { bad = 1; break; } }
        uint64_t span = g->hdr_n + g->used + (tr == TR_NONE ? 0 : 8);
        if (addto(&at, span, x->container_size) || addto(&cat, g->usize, x->content_size)) { bad = 1; break; }
        /* the unit's stream: the member's, and 03 00 after an open one */
        uint64_t sused = g->used + (op ? 2 : 0), body_end = g->unit_at + g->unit_n;
        g->cp_first = cps;
        g->cp_count = ncp;
        vgd_checkpoint prev = { 0, 0, (g->unit_at + 1) * 8, 0, 0, 0, 0 };
        for (uint64_t j = 0; j < ncp; ++j) {
            vgd_checkpoint *c = &x->cp[cps + j];
            uint64_t dob, dcp, drb, hback;
            if (iv(b, n, &i, &dob) || iv(b, n, &i, &dcp) || iv(b, n, &i, &drb) || iv(b, n, &i, &hback) || i + 2 > n) { bad = 1; break; }
            c->obit = prev.obit; c->cpos = prev.cpos; c->rbit = prev.rbit;
            if (addto(&c->obit, dob, sused * 8) || addto(&c->cpos, dcp, g->usize) || addto(&c->rbit, drb, body_end * 8)) { bad = 1; break; }
            c->mode = b[i] & 3; c->final = (b[i] >> 2) & 1; c->partial = b[i + 1];
            int extra = b[i] >> 3;
            i += 2;
            c->hbit = c->mode == VGD_IN_DYNAMIC ? c->rbit - hback : 0;
            if (extra || c->mode > VGD_IN_DYNAMIC || (c->partial >> (c->obit & 7)) != 0 || c->obit / 8 >= sused || c->rbit / 8 >= body_end ||
                (c->mode == VGD_IN_DYNAMIC && (hback == 0 || hback > c->rbit - (g->unit_at + 1) * 8)) || (c->mode != VGD_IN_DYNAMIC && hback) ||
                (j == 0 && (dob || dcp || drb || c->mode != VGD_AT_BLOCK)) || (j > 0 && (dob == 0 || drb == 0))) { bad = 1; break; }
            prev = *c;
        }
        cps += ncp;
        /* a member the file ends before its trailer is the last one */
        if (!bad && tr == TR_NONE && !op && k + 1 != nm) bad = 1;
    }
    uint64_t tn = 0, tm = 0;
    if (!bad && (iv(b, n, &i, &tn) || iv(b, n, &i, &tm) || tm > 1)) bad = 1;
    free(b);
    if (!bad) {
        x->ncp = cps;
        x->tail_at = at;
        x->tail_n = tn;
        x->tail_mode = (uint8_t)tm;
        x->tail_rec = rat;
        if (nm == 0 || i != n || at > x->container_size || tn != x->container_size - at || cat != x->content_size ||
            (tm == 1 && addto(&rat, tn, x->index_at)) || rat != x->index_at) bad = 1;
    }
    if (bad) { seterr(err, errlen, "gzip: the record's index is not consistent"); return VG_ERR; }
    return VG_OK;
}

/* ---- the encoder ---------------------------------------------------------------------------------------------------- */

typedef struct genc {
    gindex x;
    const vg_reader *content, *record;
    vgu_cursor *cur;
    uint64_t cur_member;          /* the member the cursor is open on, or UINT64_MAX */
    unsigned char *buf;
} genc;

static void genc_free(genc *e)
{
    if (!e) return;
    free_index(&e->x);
    vgu_cursor_free(e->cur);
    free(e->buf);
    free(e);
}

static genc *genc_open(const vg_reader *content, const vg_reader *record, int ver, char *err, size_t errlen)
{
    genc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "gzip: out of memory"); return NULL; }
    e->content = content;
    e->record = record;
    e->cur_member = UINT64_MAX;
    if (load_index(record, content->size, &e->x, ver, err, errlen) != VG_OK) { genc_free(e); return NULL; }
    e->cur = vgu_cursor_new();
    e->buf = malloc(BUFN);
    if (!e->cur || !e->buf) { genc_free(e); seterr(err, errlen, "gzip: out of memory"); return NULL; }
    for (uint64_t i = 0; i < e->x.n; ++i) {
        char why[512];
        unsigned char kind = 0;
        if (ver >= 2 && (rd(record, e->x.m[i].unit_at, &kind, 1) != VG_OK || (kind != VGU_FAMILY && kind != VGU_7ZX && !(ver >= 3 && (kind == VGU_GOFL || kind == VGU_IZIP))))) {
            seterr(err, errlen, "gzip: member %llu: a GZIP 2 record keeps only family and 7-Zip units (this one is of kind %u)", (unsigned long long)i, kind);
            genc_free(e);
            return NULL;
        }
        if (vgu_check(e->cur, record, e->x.m[i].unit_at, e->x.m[i].unit_at + e->x.m[i].unit_n, why, sizeof why) != VG_OK) {
            seterr(err, errlen, "gzip: member %llu: %s", (unsigned long long)i, why);
            genc_free(e);
            return NULL;
        }
    }
    return e;
}

/* the CRC-32 of member g's decoded bytes */
static int member_crc(genc *e, gx *g, char *err, size_t errlen)
{
    if (g->crc_known) return VG_OK;
    uLong crc = crc32(0L, Z_NULL, 0);
    for (uint64_t p = 0; p < g->usize;) {
        size_t k = g->usize - p < BUFN ? (size_t)(g->usize - p) : BUFN;
        if (rd(e->content, g->content_at + p, e->buf, k) != VG_OK) { seterr(err, errlen, "gzip: the content does not read"); return VG_ERR; }
        crc = crc32(crc, e->buf, (uInt)k);
        p += k;
    }
    g->crc = (uint32_t)crc;
    g->crc_known = 1;
    return VG_OK;
}

static int genc_read(genc *e, uint64_t at, unsigned char *o, size_t n, char *err, size_t errlen)
{
    gindex *x = &e->x;
    if (at > x->container_size || n > x->container_size - at) { seterr(err, errlen, "gzip: a read past the file's end"); return VG_ERR; }
    while (n) {
        size_t k;
        if (at >= x->tail_at) {
            k = n;
            if (x->tail_mode) { if (rd(e->record, x->tail_rec + (at - x->tail_at), o, k) != VG_OK) { seterr(err, errlen, "gzip: the record does not read"); return VG_ERR; } }
            else memset(o, 0, k);
        } else {
            uint64_t lo = 0, hi = x->n;
            while (hi - lo > 1) { uint64_t mid = (lo + hi) / 2; if (x->m[mid].at <= at) lo = mid; else hi = mid; }
            gx *g = &x->m[lo];
            uint64_t s_at = g->at + g->hdr_n, t_at = s_at + g->used;
            if (at < s_at) {
                k = s_at - at < n ? (size_t)(s_at - at) : n;
                if (rd(e->record, g->hdr_rec + (at - g->at), o, k) != VG_OK) { seterr(err, errlen, "gzip: the record does not read"); return VG_ERR; }
            } else if (at < t_at) {
                uint64_t off = at - s_at;
                k = t_at - at < n ? (size_t)(t_at - at) : n;
                {
                    if (e->cur_member != lo) {
                        uint64_t sused = g->used + (g->open ? 2 : 0);
                        vgu_unit u = { g->unit_at, g->unit_at + g->unit_n, g->content_at, g->usize, 0, sused, sused,
                                       x->cp + g->cp_first, (size_t)g->cp_count };
                        e->cur_member = UINT64_MAX;
                        if (vgu_cursor_open(e->cur, e->content, e->record, &u, err, errlen) != VG_OK) return VG_ERR;
                        e->cur_member = lo;
                    }
                    if (vgu_cursor_read(e->cur, off, o, k, err, errlen) != VG_OK) { e->cur_member = UINT64_MAX; return VG_ERR; }
                }
            } else {
                k = t_at + 8 - at < n ? (size_t)(t_at + 8 - at) : n;
                if (g->trailer == TR_RAW) {
                    if (rd(e->record, g->tr_rec + (at - t_at), o, k) != VG_OK) { seterr(err, errlen, "gzip: the record does not read"); return VG_ERR; }
                } else {
                    unsigned char t[8];
                    if (member_crc(e, g, err, errlen) != VG_OK) return VG_ERR;
                    wr32(t, g->crc);
                    wr32(t + 4, (uint32_t)g->usize);
                    memcpy(o, t + (at - t_at), k);
                }
            }
        }
        o += k;
        at += k;
        n -= k;
    }
    return VG_OK;
}

/* ---- decode --------------------------------------------------------------------------------------------------------- */

/* the bytes [at, at + n) of a record held in memory (decode's index); bytes before them read as zero */
typedef struct memspan { const unsigned char *p; uint64_t at; size_t n; } memspan;
static int memspan_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const memspan *m = ctx;
    memset(buf, 0, n);
    if (at + n <= m->at || at >= m->at + m->n) return VG_OK;
    uint64_t lo = at > m->at ? at : m->at, hi = at + n < m->at + m->n ? at + n : m->at + m->n;
    memcpy((unsigned char *)buf + (lo - at), m->p + (lo - m->at), (size_t)(hi - lo));
    return VG_OK;
}

typedef struct cplist { vgd_checkpoint *p; uint64_t n, cap; } cplist;
static int cp_push(void *user, const vgd_checkpoint *cp)
{
    cplist *l = user;
    if (l->n == l->cap) {
        uint64_t cap = l->cap ? l->cap * 2 : 256;
        vgd_checkpoint *q = realloc(l->p, (size_t)cap * sizeof *q);
        if (!q) return VG_ERR;
        l->p = q;
        l->cap = cap;
    }
    l->p[l->n++] = *cp;
    return VG_OK;
}

/* a writer that counts what passes through it (and, for the content, takes its CRC-32) */
typedef struct counted { vg_writer *w; uint64_t n; uLong crc; int crc_on; } counted;
static int counted_write(void *ctx, const void *b, size_t n)
{
    counted *c = ctx;
    if (c->w->write(c->w->ctx, b, n) != VG_OK) return VG_ERR;
    c->n += n;
    if (c->crc_on) c->crc = crc32(c->crc, b, (uInt)n);
    return VG_OK;
}

/* an open stream as a whole one: the member's bytes [at, at + used), then 03 00 */
typedef struct openrd { const vg_reader *c; uint64_t at, used; } openrd;
static int openrd_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const openrd *s = ctx;
    unsigned char *o = buf;
    if (at < s->used) {
        size_t k = s->used - at < n ? (size_t)(s->used - at) : n;
        if (rd(s->c, s->at + at, o, k) != VG_OK) return VG_ERR;
        o += k; at += k; n -= k;
    }
    if (n) {
        if (at - s->used + n > 2) return VG_ERR;
        memcpy(o, FINAL_BLOCK + (at - s->used), n);
    }
    return VG_OK;
}

static int copy_out(const vg_reader *r, uint64_t at, uint64_t n, vg_writer *w, unsigned char *buf)
{
    while (n) {
        size_t k = n < BUFN ? (size_t)n : BUFN;
        if (rd(r, at, buf, k) != VG_OK || w->write(w->ctx, buf, k) != VG_OK) return VG_ERR;
        at += k;
        n -= k;
    }
    return VG_OK;
}

static int gzip_decode_v(const vg_reader *c, vg_writer *content_out, vg_writer *record_out, int ver, char *err, size_t errlen)
{
    if (!gzip_recognise(c)) { seterr(err, errlen, "gzip: not a gzip file"); return VG_ERR; }
    gwalk w;
    if (walk(c, &w, err, errlen) != VG_OK) return VG_ERR;
    counted cc = { content_out, 0, 0, 1 }, rc_ = { record_out, 0, 0, 0 };
    vg_writer content_w = { &cc, counted_write }, record_w = { &rc_, counted_write };
    int rc = VG_ERR;
    cplist cps = { 0 };
    unsigned char *buf = malloc(BUFN), *hdr = malloc(GZ_HDR_MAX), *prev = malloc(GZ_HDR_MAX);
    gx *X = calloc(w.n ? (size_t)w.n : 1, sizeof *X);
    vgz_search *zs = vgz_search_new_flags(VGZ_END_FLUSH | VGZ_OLD_ZLIB);
    vbuf ix = { 0 };
    gindex back = { 0 };
    uint64_t prev_n = 0, prev_rec = 0;
    if (!buf || !hdr || !prev || !X || !zs) { seterr(err, errlen, "gzip: out of memory"); goto done; }
    for (uint64_t i = 0; i < w.n; ++i) {
        const gmem *g = &w.m[i];
        gx *q = &X[i];
        q->at = g->at; q->hdr_n = g->hdr_n; q->used = g->used; q->usize = g->usize; q->open = g->open; q->content_at = cc.n;
        if (rd(c, g->at, hdr, (size_t)g->hdr_n) != VG_OK) { seterr(err, errlen, "gzip: it does not read"); goto done; }
        if (i > 0 && g->hdr_n == prev_n && memcmp(hdr, prev, (size_t)g->hdr_n) == 0) { q->hdr_mode = 0; q->hdr_rec = prev_rec; }
        else {
            q->hdr_mode = 1;
            q->hdr_rec = prev_rec = rc_.n;
            if (record_w.write(record_w.ctx, hdr, (size_t)g->hdr_n) != VG_OK) { seterr(err, errlen, "gzip: the record cannot be written"); goto done; }
            memcpy(prev, hdr, (size_t)g->hdr_n);
            prev_n = g->hdr_n;
        }
        q->unit_at = rc_.n;
        q->cp_first = cps.n;
        cc.crc = crc32(0L, Z_NULL, 0);
        openrd orr = { c, g->at + g->hdr_n, g->used };
        vg_reader ovr = { &orr, g->used + 2, openrd_read };
        const vg_reader *src = g->open ? &ovr : c;
        uint64_t s_at = g->open ? 0 : g->at + g->hdr_n, s_n = g->used + (g->open ? 2 : 0);
        vgu_decode_args a = { src, s_at, s_n, g->usize, NULL, 0, &content_w, &record_w, rc_.n, cp_push, &cps, zs, NULL, NULL };
        vgu_decode_result res;
        char why[512];
        if ((ver >= 3 ? vgu_decode_exact_with(&a, VGU_X_7Z | VGU_X_GO | VGU_X_IZIP, &res, why, sizeof why)
             : ver >= 2 ? vgu_decode_exact_7z(&a, &res, why, sizeof why) : vgu_decode(&a, &res, why, sizeof why)) != VG_OK) {
            seterr(err, errlen, "gzip: the stream at byte %llu: %s", (unsigned long long)(g->at + g->hdr_n), why); goto done;
        }
        if (res.produced != g->usize || res.used != s_n || res.record_end != rc_.n) {
            seterr(err, errlen, "gzip: the stream at byte %llu does not read again as it did", (unsigned long long)(g->at + g->hdr_n)); goto done;
        }
        q->unit_n = res.record_end - q->unit_at;
        q->cp_count = cps.n - q->cp_first;
        q->trailer = g->trailer;
        if (g->trailer == TR_RAW) {
            if (g->crc == (uint32_t)cc.crc && g->isize == (uint32_t)g->usize) q->trailer = TR_MADE;
            else {
                q->tr_rec = rc_.n;
                if (copy_out(c, g->at + g->hdr_n + g->used, 8, &record_w, buf) != VG_OK) { seterr(err, errlen, "gzip: the record cannot be written"); goto done; }
            }
        }
    }
    uint64_t tail_n = c->size - w.tail_at;
    uint8_t tail_mode = 0;
    for (uint64_t p = w.tail_at; p < c->size && !tail_mode;) {
        size_t k = c->size - p < BUFN ? (size_t)(c->size - p) : BUFN;
        if (rd(c, p, buf, k) != VG_OK) { seterr(err, errlen, "gzip: it does not read"); goto done; }
        for (size_t j = 0; j < k; ++j) if (buf[j]) { tail_mode = 1; break; }
        p += k;
    }
    uint64_t tail_rec = rc_.n;
    if (tail_mode && copy_out(c, w.tail_at, tail_n, &record_w, buf) != VG_OK) { seterr(err, errlen, "gzip: the record cannot be written"); goto done; }
    uint64_t index_at = rc_.n;
    if (ver >= 2 && cps.n) { seterr(err, errlen, "gzip: a GZIP 2 unit with checkpoints"); goto done; }
    put_index(&ix, X, w.n, cps.p, tail_n, tail_mode, c->size, w.content_size, index_at, ver);
    if (ix.oom) { seterr(err, errlen, "gzip: out of memory"); goto done; }
    if (record_w.write(record_w.ctx, ix.p, ix.n) != VG_OK) { seterr(err, errlen, "gzip: the record cannot be written"); goto done; }
    if (cc.n != w.content_size) { seterr(err, errlen, "gzip: decode wrote other sizes than its index says"); goto done; }
    /* the index read back as an encoder reads it must say exactly what was written */
    {
        memspan ms = { ix.p, index_at, ix.n };
        vg_reader back_r = { &ms, index_at + ix.n, memspan_read };
        if (load_index(&back_r, w.content_size, &back, ver, err, errlen) != VG_OK) goto done;
        vbuf again = { 0 };
        put_index(&again, back.m, back.n, back.cp, back.tail_n, back.tail_mode, back.container_size, back.content_size, back.index_at, ver);
        int same = !again.oom && again.n == ix.n && memcmp(again.p, ix.p, ix.n) == 0 && back.ncp == cps.n;
        for (uint64_t i = 0; same && i < w.n; ++i)
            same = back.m[i].at == X[i].at && back.m[i].unit_at == X[i].unit_at && back.m[i].content_at == X[i].content_at &&
                   back.m[i].hdr_rec == X[i].hdr_rec && back.m[i].trailer == X[i].trailer &&
                   (X[i].trailer != TR_RAW || back.m[i].tr_rec == X[i].tr_rec);
        if (same) same = back.tail_at == w.tail_at && (!tail_mode || back.tail_rec == tail_rec);
        free(again.p);
        if (!same) { seterr(err, errlen, "gzip: the record's index does not read back as written"); goto done; }
    }
    rc = VG_OK;
done:
    free(buf);
    free(hdr);
    free(prev);
    free(X);
    free(ix.p);
    free(cps.p);
    free_index(&back);
    vgz_search_free(zs);
    gwalk_free(&w);
    return rc;
}

static int gzip_decode(const vg_reader *c, vg_writer *content_out, vg_writer *record_out, char *err, size_t errlen)
{
    return gzip_decode_v(c, content_out, record_out, 1, err, errlen);
}
static int gzip2_decode(const vg_reader *c, vg_writer *content_out, vg_writer *record_out, char *err, size_t errlen)
{
    return gzip_decode_v(c, content_out, record_out, 2, err, errlen);
}

static uint64_t encoded_size_v(const vg_reader *content, const vg_reader *record, int ver, char *err, size_t errlen)
{
    gindex x;
    if (read_trailer(record, &x, ver, err, errlen) != VG_OK) return UINT64_MAX;
    if (x.content_size != content->size) { seterr(err, errlen, "gzip: the content is not the size its record says"); return UINT64_MAX; }
    return x.container_size;
}
static uint64_t gzip_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoded_size_v(content, record, 1, err, errlen);
}
static uint64_t gzip2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoded_size_v(content, record, 2, err, errlen);
}

static void *gzip_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return genc_open(content, record, 1, err, errlen);
}
static void *gzip2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return genc_open(content, record, 2, err, errlen);
}

static int gzip_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    return genc_read(h, at, buf, n, err, errlen);
}

static void gzip_encoder_close(void *h) { genc_free(h); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t gzip_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_gzip = {
    VG_PLUGIN_ABI, "GZIP", 1,
    "gzip file (RFC 1952), one member or several, finished or left open by a flush: their decoded bytes as one file; "
    "deflate made again by zlib where it can be (the zlib family), else kept as its tokens",
    gzip_recognise, gzip_list, gzip_decode, gzip_encoded_size, gzip_encoder_open, gzip_encode, gzip_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = gzip_record_kept
};

/* ---- record_kept (vgplugin.h): each member's unit by vgu_record_kept (a family unit and, in version 2, a 7-Zip unit 0;
 * a token, model or 7-Zip emulation unit kept); headers, raw trailers, the tail and the index are layout ---- */
static uint64_t gzip_kept(const vg_reader *record, int ver)
{
    char err[160];
    unsigned char t[TRAILER];
    gindex x;
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK) return UINT64_MAX;
    if (load_index(record, rd64(t + 16), &x, ver, err, sizeof err) != VG_OK) { free_index(&x); return UINT64_MAX; }
    uint64_t kept = 0;
    for (uint64_t k = 0; k < x.n && kept != UINT64_MAX; ++k) {
        uint64_t u = vgu_record_kept(record, x.m[k].unit_at, x.m[k].unit_n);
        kept = u == UINT64_MAX ? UINT64_MAX : kept + u;
    }
    free_index(&x);
    return kept;
}
static uint64_t gzip_record_kept(const vg_reader *record) { return gzip_kept(record, 1); }

/* arc-7zdeflate */
static uint64_t gzip2_record_kept(const vg_reader *record) { return gzip_kept(record, 2); }

const vg_plugin vg_plugin_gzip2 = {
    VG_PLUGIN_ABI, "GZIP", 2,
    "gzip file (RFC 1952), one member or several, finished or left open by a flush: their decoded bytes as one file; "
    "deflate made again exactly by zlib (the zlib family) or by 7-Zip's Deflate (-mx5, -mx7, -mx9, -mx1), else refused",
    gzip_recognise, gzip_list, gzip2_decode, gzip2_encoded_size, gzip2_encoder_open, gzip_encode, gzip_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = gzip2_record_kept
};
/* (end arc-7zdeflate) */

/* VERSION 3 (arc-deflatezoo, 28 December): version 2's exact paths (the walk, members, open members, headers, trailers
 * and tail; the zlib family with zlib 1.0's engines and the end-of-content flush; 7-Zip's Deflate), and Go's
 * compress/flate (unit kind 6) and Info-ZIP's deflate (unit kind 7: GNU gzip's deflate is the same code, and gzip -6 is
 * its level 6: F.E.A.R.'s fear-linuxserver-1.08.tar.gz made again bit for bit). Layout GZIP/3, trailer "VGGZIPR3";
 * only version 3 closes it. A stream none makes refuses the file. */
static int gzip3_decode(const vg_reader *c, vg_writer *content_out, vg_writer *record_out, char *err, size_t errlen)
{
    return gzip_decode_v(c, content_out, record_out, 3, err, errlen);
}
static uint64_t gzip3_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoded_size_v(content, record, 3, err, errlen);
}
static void *gzip3_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return genc_open(content, record, 3, err, errlen);
}
static uint64_t gzip3_record_kept(const vg_reader *record) { return gzip_kept(record, 3); }

const vg_plugin vg_plugin_gzip3 = {
    VG_PLUGIN_ABI, "GZIP", 3,
    "gzip file (RFC 1952) as version 2, deflate made again exactly by the zlib family, 7-Zip's Deflate, Go's "
    "compress/flate or Info-ZIP's and GNU gzip's deflate, else refused",
    gzip_recognise, gzip_list, gzip3_decode, gzip3_encoded_size, gzip3_encoder_open, gzip_encode, gzip_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = gzip3_record_kept
};
