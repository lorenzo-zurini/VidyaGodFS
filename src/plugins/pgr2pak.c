/* pgr2pak.c - the PGR2PAK format plugin, version 1 (vgplugin.h): Bizarre Creations' chunk packs of Project Gotham Racing 2
 * (Xbox: Game/Areas/<city>.pak_day, .pak_night, .pak_overcast, .pak_common and Cache/Cars/<car>.pak_hrd: "INDX"; 202
 * files on the disc). A coded format over segrec.h: the content is every chunk as it really is (a zlib chunk inflated);
 * the record keeps the rest. It reads no side inputs.
 *
 * THE FORMAT (little-endian; read from the 202 real packs, no published description). The INDX table: "INDX", 0, the
 * end E of the chunks' data (counted from byte 12), the number of entries N; then N entries of 16 bytes: the chunk's
 * four-character tag ("WMSH", "GPUD", "TEX", ..., the last one "END" of no bytes), a 32-bit version, its size (bits 0-29)
 * and flags (bits 30-31), and its offset counted from byte 12 (the chunk is at offset + 12). The chunks follow the table
 * in offset order, at 4-byte boundaries (the bytes between them whatever the tool left there), the last at 12 + E; the
 * pack ends 12 bytes later with "END" and 8 zero bytes. A chunk whose bit 31 is set is COMPRESSED: a 32-bit size (the
 * inflated size rounded up: 0 to 8 bytes more than the stream makes), then a zlib stream LEFT OPEN: a 2-byte head (78 DA)
 * and deflate blocks ending with a sync flush (00 00 FF FF) at the chunk's end, no last block and no Adler-32 (all 380
 * on the disc); every other chunk is stored (its bytes as they are). Bit 30 (with bit 31 or alone) is not read.
 *
 * Each compressed chunk's open stream is a deflate UNIT (deflate.h) given the stream and then 03 00 (the empty last block
 * Z_FINISH adds after a flush), as gzip.c gives an open member: the zlib family's setting when zlib makes it again (the
 * search with VGZ_END_FLUSH), else the model or its tokens; a segment makes the stream with the 03 00 and keeps all but
 * those 2 bytes. Listing inflates each compressed chunk (zlib, counting) to know its size. Each stream decodes from its
 * own start: a read restarts at the chunk (the largest is under 20 MB decoded).
 *
 * CONTENT: every chunk's bytes (a compressed chunk's inflated), in offset order. MEMBERS: every chunk by its tag
 * ("WMSH", "GPUD"; the NULs of a short tag left out; a tag the pack holds twice gets "~2"), the END chunk too when it has
 * bytes (none does). RECORD LAYOUT PGR2PAK/1 (segrec.h, trailer magic "VGPGR2P1", no head): over the pack in order,
 * SR_RAW (the table, a compressed chunk's decoded size and zlib head, the bytes between chunks, the END trailer),
 * SR_STORED (a stored chunk), K_DEFLATE (arg = the stream's bytes; the record the unit's bytes).
 *
 * Recognised: "INDX" and 0, 1 to 65,536 entries whose table fits, every chunk after the table, inside the pack, in
 * offset order without overlap, the chunks' end E within the pack, every tag of letters, digits and NULs; a compressed
 * chunk with no zlib head, one that does not inflate to its end without finishing, or one the unit does not make again
 * refuses the pack.
 */
#include "deflate.h"
#include "segrec.h"
#include "vgplugin.h"
#include "zfamily.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define WHO "pgr2pak"
#define K_DEFLATE SR_CODED
#define PK_MAX 65536u

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct chunk { uint64_t at, n, dn, pn; int z; char name[8]; size_t name_n; } chunk;
typedef struct pak { chunk *c; uint32_t n; uint64_t table; } pak;

static int by_at(const void *a, const void *b) { const chunk *x = a, *y = b; return x->at < y->at ? -1 : x->at > y->at; }

static int is_zlib_head(const unsigned char h[2]) { return (h[0] & 0x0F) == 8 && (h[0] >> 4) <= 7 && !(h[1] & 0x20) && ((h[0] << 8 | h[1]) % 31) == 0; }

/* how many bytes the chunk's zlib stream inflates to (it is left open: it must take every byte to the chunk's end and
 * not finish); VG_ERR when it does not inflate so */
static int inflated_size(const vg_reader *c, const chunk *k, uint64_t *out)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    if (inflateInit(&z) != Z_OK) return VG_ERR;
    unsigned char in[65536], ob[65536];
    uint64_t at = k->at + 4, left = k->n - 4, made = 0;
    int r = Z_OK;
    while (left && r == Z_OK) {
        const size_t q = left < sizeof in ? (size_t)left : sizeof in;
        if (sr_rd(c, at, in, q) != VG_OK) { r = Z_DATA_ERROR; break; }
        z.next_in = in; z.avail_in = (uInt)q;
        do {
            z.next_out = ob; z.avail_out = sizeof ob;
            r = inflate(&z, Z_SYNC_FLUSH);
            made += sizeof ob - z.avail_out;
            if (made > SR_MAX_SEG) r = Z_DATA_ERROR;
        } while (r == Z_OK && (z.avail_in || !z.avail_out));
        if (r == Z_BUF_ERROR) r = Z_OK;
        at += q; left -= q;
    }
    inflateEnd(&z);
    if (r != Z_OK || left) return VG_ERR;
    *out = made;
    return VG_OK;
}

static int read_pak(const vg_reader *c, pak *P, int sizes, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[16];
    if (c->size < 32 || sr_rd(c, 0, h, 16) != VG_OK || memcmp(h, "INDX", 4) != 0 || le32(h + 4) != 0) { sr_seterr(err, errlen, WHO ": not a PGR2 pack (\"INDX\", 0)"); return VG_ERR; }
    const uint64_t E = le32(h + 8), n = le32(h + 12);
    if (n == 0 || n > PK_MAX || 16 + 16 * n > c->size || 12 + E > c->size) { sr_seterr(err, errlen, WHO ": %llu entries whose table does not fit", (unsigned long long)n); return VG_ERR; }
    unsigned char *t = malloc((size_t)(16 * n));
    P->c = calloc((size_t)n, sizeof *P->c);
    if (!t || !P->c) { free(t); sr_seterr(err, errlen, WHO ": out of memory"); goto bad; }
    if (sr_rd(c, 16, t, (size_t)(16 * n)) != VG_OK) { free(t); sr_seterr(err, errlen, WHO ": the table does not read"); goto bad; }
    P->table = 16 + 16 * n;
    for (uint64_t i = 0; i < n; ++i) {
        const unsigned char *e = t + 16 * i;
        chunk *k = &P->c[i];
        for (int q = 0; q < 4; ++q) {
            const unsigned char ch = e[q];
            if (!(ch == 0 || (ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z'))) { free(t); sr_seterr(err, errlen, WHO ": entry %llu's tag is not letters and digits", (unsigned long long)i); goto bad; }
            if (ch) k->name[k->name_n++] = (char)ch;
        }
        if (!k->name_n) k->name[k->name_n++] = '_';
        const uint32_t sz = le32(e + 8);
        k->n = sz & 0x3FFFFFFFu;
        k->z = (sz >> 31) != 0;
        k->at = (uint64_t)le32(e + 12) + 12;
        if (k->at < P->table || k->at > c->size || k->n > c->size - k->at) { free(t); sr_seterr(err, errlen, WHO ": chunk %llu (%llu bytes at %llu) lies outside the chunks", (unsigned long long)i, (unsigned long long)k->n, (unsigned long long)k->at); goto bad; }
    }
    free(t);
    P->n = (uint32_t)n;
    qsort(P->c, P->n, sizeof *P->c, by_at);
    for (uint32_t i = 1; i < P->n; ++i)
        if (P->c[i].at < P->c[i - 1].at + P->c[i - 1].n) { sr_seterr(err, errlen, WHO ": two chunks overlap at %llu", (unsigned long long)P->c[i].at); goto bad; }
    for (uint32_t i = 0; i < P->n; ++i) {
        chunk *k = &P->c[i];
        if (!k->z) continue;
        unsigned char zh[6];
        if (k->n < 4 + 2 + 4 || sr_rd(c, k->at, zh, 6) != VG_OK || !is_zlib_head(zh + 4)) { sr_seterr(err, errlen, WHO ": the compressed chunk %s at %llu has no zlib head", k->name, (unsigned long long)k->at); goto bad; }
        k->dn = le32(zh);
        if (sizes && inflated_size(c, k, &k->pn) != VG_OK) { sr_seterr(err, errlen, WHO ": the compressed chunk %s at %llu does not inflate to its end (left open)", k->name, (unsigned long long)k->at); goto bad; }
    }
    return VG_OK;
bad:
    free(P->c);
    memset(P, 0, sizeof *P);
    return VG_ERR;
}

/* ---- buffers --------------------------------------------------------------------------------------------------- */

typedef struct mb { unsigned char *p; size_t n, cap; int oom; } mb;
static int mb_write(void *ctx, const void *b, size_t n)
{
    mb *m = ctx;
    if (m->n + n > m->cap) {
        size_t c = m->cap ? m->cap * 2 : 65536;
        while (c < m->n + n) c *= 2;
        unsigned char *q = realloc(m->p, c);
        if (!q) { m->oom = 1; return VG_ERR; }
        m->p = q; m->cap = c;
    }
    memcpy(m->p + m->n, b, n); m->n += n;
    return VG_OK;
}
typedef struct mr { const unsigned char *p; size_t n; } mr;
static int mr_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    mr *m = ctx;
    if (at > m->n || n > m->n - at) return VG_ERR;
    memcpy(buf, m->p + at, n);
    return VG_OK;
}

/* ---- the generator ----------------------------------------------------------------------------------------------- */

typedef struct gst { vgu_cursor *cur; } gst;
static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n) { sr_seterr(err, errlen, WHO ": the record's head does not read"); return NULL; }
    gst *g = calloc(1, sizeof *g);
    if (g && !(g->cur = vgu_cursor_new())) { free(g); g = NULL; }
    if (!g) sr_seterr(err, errlen, WHO ": out of memory");
    return g;
}
static void g_free(void *s) { gst *g = s; if (g) { vgu_cursor_free(g->cur); free(g); } }
static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_DEFLATE || s->arg == 0 || s->arg != s->n || s->r_n == 0) { sr_seterr(err, errlen, WHO ": a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}
static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    gst *g = state;
    mr mc = { content, (size_t)s->c_n }, mrr = { rec, (size_t)s->r_n };
    vg_reader rc = { &mc, s->c_n, mr_read }, rr = { &mrr, s->r_n, mr_read };
    vgu_unit u;
    memset(&u, 0, sizeof u);
    /* (the unit is the open stream and the 03 00 it was given after it: made whole, its last two bytes dropped) */
    u.rec_at = 0; u.rec_end = s->r_n; u.content_at = 0; u.content_n = s->c_n; u.n = s->n + 2; u.used = (uint64_t)s->arg + 2;
    char why[256];
    unsigned char *tmp = malloc((size_t)s->n + 2);
    if (!tmp) { sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    if (vgu_check(g->cur, &rr, 0, s->r_n, why, sizeof why) != VG_OK || vgu_cursor_open(g->cur, &rc, &rr, &u, why, sizeof why) != VG_OK ||
        vgu_cursor_read(g->cur, 0, tmp, (size_t)s->n + 2, why, sizeof why) != VG_OK) {
        free(tmp);
        sr_seterr(err, errlen, WHO ": a chunk's stream is not made again: %s", why);
        return VG_ERR;
    }
    memcpy(out, tmp, (size_t)s->n);
    free(tmp);
    return VG_OK;
}

static const sr_plugin SP = { WHO, { 'V', 'G', 'P', 'G', 'R', '2', 'P', '1' }, 1, gen, g_new, g_free, g_check };

/* an open stream as a whole one: the chunk's stream [at, at + n), then 03 00 (an empty last block with the fixed codes,
 * the block Z_FINISH would have added after the flush) */
static const unsigned char FINAL_BLOCK[2] = { 0x03, 0x00 };
typedef struct openrd { const vg_reader *c; uint64_t at, n; } openrd;
static int openrd_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const openrd *r = ctx;
    unsigned char *o = buf;
    if (at < r->n) {
        size_t k = r->n - at < n ? (size_t)(r->n - at) : n;
        if (sr_rd(r->c, r->at + at, o, k) != VG_OK) return VG_ERR;
        o += k; at += k; n -= k;
    }
    if (n) {
        if (at - r->n + n > 2) return VG_ERR;
        memcpy(o, FINAL_BLOCK + (at - r->n), n);
    }
    return VG_OK;
}

/* a compressed chunk's stream (after its decoded size and 2-byte head, to the chunk's end, left open by a flush) as a
 * unit: VG_OK when the whole of it (with 03 00 after it) is one deflate stream the unit makes again */
static int unit(const vg_reader *c, const chunk *k, vgz_search *zs, mb *cont, mb *rec, uint64_t *produced)
{
    vg_writer wc = { cont, mb_write }, wr = { rec, mb_write };
    openrd o = { c, k->at + 6, k->n - 6 };
    vg_reader orr = { &o, k->n - 6 + 2, openrd_read };
    vgu_decode_args ua = { &orr, 0, k->n - 6 + 2, SR_MAX_SEG, NULL, 0, &wc, &wr, 0, NULL, NULL, zs, NULL, NULL };
    vgu_decode_result res;
    char why[256];
    cont->n = rec->n = 0;
    if (vgu_decode(&ua, &res, why, sizeof why) != VG_OK || cont->oom || rec->oom || res.used != k->n - 6 + 2) return VG_ERR;
    *produced = res.produced;
    return VG_OK;
}

static int pk_recognise(const vg_reader *c)
{
    unsigned char h[8];
    if (c->size < 32 || sr_rd(c, 0, h, 8) != VG_OK || memcmp(h, "INDX", 4) != 0) return 0;
    pak P;
    if (read_pak(c, &P, 0, NULL, 0) != VG_OK) return 0;
    free(P.c);
    return 1;
}

static int pk_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    pak P;
    if (read_pak(c, &P, 1, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
    uint64_t at = 0;
    for (uint32_t i = 0; i < P.n; ++i) {
        const chunk *k = &P.c[i];
        const uint64_t n = k->z ? k->pn : k->n;
        if (!n && !memcmp(k->name, "END", 3) && k->name_n == 3) continue;
        if (sr_list_add(l, (const unsigned char *)k->name, k->name_n, at, n, err, errlen) != VG_OK) goto out;
        at += n;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
out:
    sr_list_free(l);
    free(P.c);
    return rc;
}

static int pk_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (err && errlen) err[0] = 0;
    pak P;
    if (read_pak(c, &P, 1, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    vgz_search *zs = vgz_search_new_flags(VGZ_END_FLUSH | VGZ_OLD_ZLIB);
    mb cont = { 0 }, rec = { 0 };
    unsigned char *orig = NULL;
    uint64_t at = 0, nz = 0;
    if (!b || !zs) { if (b) sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
    for (uint32_t i = 0; i < P.n; ++i) {
        const chunk *k = &P.c[i];
        if (k->at > at && sr_raw(b, c, at, k->at - at, err, errlen) != VG_OK) goto out;
        at = k->at + k->n;
        if (!k->z) { if (k->n && sr_stored(b, c, k->at, k->n, err, errlen) != VG_OK) goto out; continue; }
        uint64_t produced, used = k->n - 6;
        if (k->n - 6 > SR_MAX_SEG || unit(c, k, zs, &cont, &rec, &produced) != VG_OK || produced != k->pn) {
            sr_seterr(err, errlen, WHO ": the chunk %s at %llu is not one deflate stream left open by a flush", k->name, (unsigned long long)k->at);
            goto out;
        }
        free(orig);
        if (!(orig = malloc((size_t)k->n - 6)) || sr_rd(c, k->at + 6, orig, (size_t)k->n - 6) != VG_OK) { sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
        const int r = sr_check(b, sr_build_count(b) + 1, K_DEFLATE, (uint32_t)used, orig, k->n - 6, cont.p, cont.n, rec.p, rec.n, err, errlen);
        if (r <= 0) { if (!r) sr_seterr(err, errlen, WHO ": the chunk %s's stream is not made again", k->name); goto out; }
        if (sr_raw(b, c, k->at, 6, err, errlen) != VG_OK || sr_put(b, K_DEFLATE, (uint32_t)used, k->n - 6, cont.p, cont.n, rec.p, rec.n, err, errlen) != VG_OK) goto out;
        ++nz;
    }
    if (at < c->size && sr_raw(b, c, at, c->size - at, err, errlen) != VG_OK) goto out;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, WHO ": %u chunks, %llu zlib streams", P.n, (unsigned long long)nz);
out:
    sr_build_free(b);
    vgz_search_free(zs);
    free(cont.p); free(rec.p); free(orig);
    free(P.c);
    return rc;
}

static uint64_t pk_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *pk_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int pk_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void pk_encoder_close(void *e) { sr_enc_close(e); }

const vg_plugin vg_plugin_pgr2pak = {
    VG_PLUGIN_ABI, "PGR2PAK", 1,
    "Project Gotham Racing 2 chunk pack (\"INDX\": tagged chunks, stored or zlib): every chunk, zlib made again by the "
    "zlib family or its tokens",
    pk_recognise, pk_list, pk_decode, pk_encoded_size, pk_encoder_open, pk_encode, pk_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
