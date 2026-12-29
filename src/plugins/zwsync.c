/* zwsync.c - ZLIBWRAP version 2 (arc-rulings, 12-22): as version 1 (zwrap.c), and a HEADER then ONE zlib stream that
 * has NO END: its last bytes are a sync flush (an empty stored block, 00 00 FF FF), with no final block and no Adler-32,
 * at exactly the file's end (Bejeweled's drm.swf: "CWS", the version, the decoded size + 8, then such a stream; Flash
 * reads only what the size says). No side inputs.
 *
 * Every file version 1 recognises is version 1's, listed, decoded and made again by version 1's code (record layout
 * ZLIBWRAP/1, segrec's "VGZWRAP1"); version 2 adds only the stream with no end (record layout ZLIBWRAP/2):
 *
 *   FOUND: the first offset H below 4096 where a zlib header (CM 8, a window of at most 32 KiB, the check bits right,
 *   no dictionary) begins a stream that inflates using every byte to the file's end without reaching its end, whose
 *   last four bytes are 00 00 FF FF and which inflates to at most 64 MiB.
 *   CONTENT: the stream's inflated bytes; one member "data".
 *   RECORD (layout ZLIBWRAP/2): the H header bytes, then a 32-byte trailer: H (32-bit), the zlib setting that makes
 *   the stream again (the level, the window bits, the memory level, the strategy: a byte each), 4 zero bytes, the
 *   content's size and the stream's size (64-bit each, little-endian), "VGZSYNC1". The stream is made again by zlib's
 *   deflate with that setting from the content: all of it with Z_NO_FLUSH, then Z_SYNC_FLUSH (as Python's
 *   zlib.compressobj(level).compress(data) + flush(Z_SYNC_FLUSH) does); decode tries the settings the header's level
 *   bits suggest first, then every level, memory level and strategy, and refuses the file when none makes it.
 *
 * SEEKING: a ZLIBWRAP/2 record can only be made again as a whole stream from its start: the encoder deflates the whole
 * content when it is opened and serves every read from that (no restart points inside the stream). Bounds: a stream and
 * a content of at most 64 MiB each.
 */
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

extern const vg_plugin vg_plugin_zlibwrap;
static const vg_plugin *const V1 = &vg_plugin_zlibwrap;

#define ZS_SCAN 4096u
#define ZS_MAX (64u << 20)
#define ZS_TRAILER 32u
#define ZS_CHUNK 65536u
static const char ZS_MAGIC[8] = { 'V', 'G', 'Z', 'S', 'Y', 'N', 'C', '1' };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static int rd(const vg_reader *c, uint64_t at, void *buf, size_t n)
{
    return at <= c->size && n <= c->size - at && c->read(c->ctx, at, buf, n) == VG_OK;
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t le64(const unsigned char *p) { return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32; }
static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }
static void w64(unsigned char *p, uint64_t v) { w32(p, (uint32_t)v); w32(p + 4, (uint32_t)(v >> 32)); }

static int zhead_ok(const unsigned char *p) { return (p[0] & 0x0F) == 8 && (p[0] >> 4) <= 7 && ((unsigned)p[0] << 8 | p[1]) % 31 == 0 && !(p[1] & 0x20); }

/* inflates the stream at `at` to the file's end: 1 when it uses every byte without reaching its end; its decoded size
 * in *out; the bytes into `keep` (room for ZS_MAX) when it is not NULL */
static int inflate_open(const vg_reader *c, uint64_t at, unsigned char *keep, uint64_t *out)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    if (inflateInit(&z) != Z_OK) return 0;
    unsigned char *in = malloc(ZS_CHUNK), *ob = keep ? NULL : malloc(ZS_CHUNK);
    int ok = in && (keep || ob);
    uint64_t pos = at, total = 0;
    int rc = Z_OK;
    while (ok && pos < c->size) {
        size_t n = c->size - pos < ZS_CHUNK ? (size_t)(c->size - pos) : ZS_CHUNK;
        if (!rd(c, pos, in, n)) { ok = 0; break; }
        pos += n;
        z.next_in = in;
        z.avail_in = (uInt)n;
        while (ok && z.avail_in) {
            if (keep) { z.next_out = keep + total; z.avail_out = (uInt)(ZS_MAX - total); }
            else { z.next_out = ob; z.avail_out = ZS_CHUNK; }
            uInt before = z.avail_out;
            rc = inflate(&z, Z_NO_FLUSH);
            total += before - z.avail_out;
            if (rc == Z_STREAM_END || (rc != Z_OK && rc != Z_BUF_ERROR) || total > ZS_MAX || (keep && total == ZS_MAX && z.avail_in)) ok = 0;
            else if (rc == Z_BUF_ERROR && before == z.avail_out) ok = 0;
        }
    }
    /* (all input used; any output still held back would be a stream not flushed at its end) */
    if (ok) {
        unsigned char tmp[16];
        z.next_out = tmp; z.avail_out = sizeof tmp;
        int r2 = inflate(&z, Z_SYNC_FLUSH);
        if ((r2 != Z_OK && r2 != Z_BUF_ERROR) || z.avail_out != sizeof tmp) ok = 0;
    }
    inflateEnd(&z);
    free(in);
    free(ob);
    *out = total;
    return ok;
}

/* the header's size H of a stream with no end (version 2's kind), or -1 */
static int64_t sync_find(const vg_reader *c)
{
    unsigned char t[4], h[ZS_SCAN + 1];
    if (c->size < 2 + 5 || !rd(c, c->size - 4, t, 4) || t[0] || t[1] || t[2] != 0xFF || t[3] != 0xFF) return -1;
    size_t got = c->size - 4 < sizeof h ? (size_t)(c->size - 4) : sizeof h;
    if (!rd(c, 0, h, got)) return -1;
    for (size_t at = 0; at + 1 < got && at < ZS_SCAN; ++at) {
        if (!zhead_ok(h + at)) continue;
        uint64_t out;
        if (inflate_open(c, at, NULL, &out)) return (int64_t)at;
    }
    return -1;
}

/* the whole stream (zlib header to its sync flush) zlib makes from `src` with a setting, compared with `want` as it
 * comes when want is not NULL (1: equal); else written into out (*on its size; room for cap). */
static int deflate_with(const unsigned char *src, uint64_t n, int level, int wbits, int mem, int strat,
                        const unsigned char *want, uint64_t wn, unsigned char *out, uint64_t cap, uint64_t *on)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    if (deflateInit2(&z, level, Z_DEFLATED, wbits, mem, strat) != Z_OK) return 0;
    unsigned char buf[ZS_CHUNK];
    uint64_t made = 0;
    int ok = 1;
    z.next_in = (Bytef *)src;
    z.avail_in = (uInt)n;
    for (int phase = 0; phase < 2 && ok; ++phase) {
        int flush = phase ? Z_SYNC_FLUSH : Z_NO_FLUSH;
        for (;;) {
            z.next_out = buf;
            z.avail_out = sizeof buf;
            int rc = deflate(&z, flush);
            if (rc != Z_OK && rc != Z_BUF_ERROR) { ok = 0; break; }
            size_t k = sizeof buf - z.avail_out;
            if (want) {
                if (made + k > wn || memcmp(want + made, buf, k)) { ok = 0; break; }
            } else {
                if (made + k > cap) { ok = 0; break; }
                memcpy(out + made, buf, k);
            }
            made += k;
            if (phase == 0 ? (z.avail_in == 0 && z.avail_out != 0) : z.avail_out != 0) break;
        }
    }
    deflateEnd(&z);
    if (ok && want && made != wn) ok = 0;
    if (on) *on = made;
    return ok;
}

/* ---- version 1's files go to version 1 ---------------------------------------------------------------------------- */

static int v2_recognise(const vg_reader *c) { return V1->recognise(c) || sync_find(c) >= 0; }

static int v2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (V1->recognise(c)) return V1->list(c, fn, user, err, errlen);
    int64_t h = sync_find(c);
    uint64_t out = 0;
    if (h < 0 || !inflate_open(c, (uint64_t)h, NULL, &out)) {
        seterr(err, errlen, "zlibwrap: not a header and one zlib or deflate stream to the end (ending, or ending in a sync flush)");
        return VG_ERR;
    }
    vg_extent e = { 0, out };
    vg_member m = { "data", out, VG_FILE, VG_IN_CONTENT, NULL, out ? 1u : 0u, &e };
    int rc = fn(user, &m);
    return rc == VG_STOP ? VG_OK : rc;
}

static int v2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (V1->recognise(c)) return V1->decode(c, content, record, err, errlen);
    int64_t h = sync_find(c);
    if (h < 0) { seterr(err, errlen, "zlibwrap: not a header and one zlib stream to the end"); return VG_ERR; }
    const uint64_t sn = c->size - (uint64_t)h;
    if (sn > ZS_MAX) { seterr(err, errlen, "zlibwrap: a stream of more than 64 MiB"); return VG_ERR; }
    unsigned char *u = malloc(ZS_MAX), *s = malloc((size_t)sn), *head = malloc((size_t)h + 1);
    uint64_t un = 0;
    int rc = VG_ERR;
    if (!u || !s || !head) { seterr(err, errlen, "zlibwrap: out of memory"); goto done; }
    if (!rd(c, (uint64_t)h, s, (size_t)sn) || !rd(c, 0, head, (size_t)h) || !inflate_open(c, (uint64_t)h, u, &un)) {
        seterr(err, errlen, "zlibwrap: the stream does not inflate");
        goto done;
    }
    /* the settings: the header's window; levels by its level bits first (0: 1, 1: 2-5, 2: 6, 3: 7-9), then the rest */
    const int wbits = (s[0] >> 4) + 8, flevel = s[1] >> 6;
    static const int by_flevel[4][9] = { { 1, 2, 3, 4, 5, 6, 7, 8, 9 }, { 2, 3, 4, 5, 1, 6, 7, 8, 9 }, { 6, 1, 2, 3, 4, 5, 7, 8, 9 }, { 9, 7, 8, 6, 1, 2, 3, 4, 5 } };
    static const int mems[9] = { 8, 9, 7, 6, 5, 4, 3, 2, 1 };
    static const int strats[5] = { Z_DEFAULT_STRATEGY, Z_FILTERED, Z_RLE, Z_HUFFMAN_ONLY, Z_FIXED };
    int found = 0, L = 0, M = 0, S = 0;
    for (int si = 0; si < 5 && !found; ++si)
        for (int mi = 0; mi < 9 && !found; ++mi)
            for (int li = 0; li < 9 && !found; ++li)
                if (deflate_with(u, un, by_flevel[flevel][li], wbits, mems[mi], strats[si], s, sn, NULL, 0, NULL)) {
                    found = 1; L = by_flevel[flevel][li]; M = mems[mi]; S = strats[si];
                }
    if (!found) { seterr(err, errlen, "zlibwrap: no zlib setting makes the stream with no end again"); goto done; }
    unsigned char t[ZS_TRAILER];
    memset(t, 0, sizeof t);
    w32(t, (uint32_t)h);
    t[4] = (unsigned char)L; t[5] = (unsigned char)wbits; t[6] = (unsigned char)M; t[7] = (unsigned char)S;
    w64(t + 8, un); w64(t + 16, sn);
    memcpy(t + 24, ZS_MAGIC, 8);
    if ((un && content->write(content->ctx, u, (size_t)un) != VG_OK) || (h && record->write(record->ctx, head, (size_t)h) != VG_OK) ||
        record->write(record->ctx, t, sizeof t) != VG_OK) {
        seterr(err, errlen, "zlibwrap: out of room");
        goto done;
    }
    rc = VG_OK;
done:
    free(u);
    free(s);
    free(head);
    return rc;
}

/* ---- the encoder ---------------------------------------------------------------------------------------------------- */

typedef struct zs_rec { uint64_t h, un, sn; int level, wbits, mem, strat; } zs_rec;

/* a ZLIBWRAP/2 record: 1 (its fields in r); 0: not one (version 1's) */
static int zs_read(const vg_reader *content, const vg_reader *record, zs_rec *r)
{
    unsigned char t[ZS_TRAILER];
    if (record->size < ZS_TRAILER || !rd(record, record->size - ZS_TRAILER, t, ZS_TRAILER) || memcmp(t + 24, ZS_MAGIC, 8)) return 0;
    r->h = le32(t); r->level = t[4]; r->wbits = t[5]; r->mem = t[6]; r->strat = t[7];
    r->un = le64(t + 8); r->sn = le64(t + 16);
    return r->h == record->size - ZS_TRAILER && r->un == content->size && r->un <= ZS_MAX && r->sn <= ZS_MAX && r->level >= 0 &&
           r->level <= 9 && r->wbits >= 8 && r->wbits <= 15 && r->mem >= 1 && r->mem <= 9 && r->strat >= 0 && r->strat <= Z_FIXED;
}

static uint64_t v2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    zs_rec r;
    if (!zs_read(content, record, &r)) return V1->encoded_size(content, record, err, errlen);
    return r.h + r.sn;
}

typedef struct zs_enc { int v1; void *e1; unsigned char *bytes; uint64_t n; } zs_enc;

static void *v2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    zs_enc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "zlibwrap: out of memory"); return NULL; }
    zs_rec r;
    if (!zs_read(content, record, &r)) {
        e->v1 = 1;
        e->e1 = V1->encoder_open(content, record, err, errlen);
        if (!e->e1) { free(e); return NULL; }
        return e;
    }
    unsigned char *u = malloc(r.un ? (size_t)r.un : 1);
    e->bytes = malloc((size_t)(r.h + r.sn) + 1);
    uint64_t made = 0;
    if (!u || !e->bytes || (r.un && !rd(content, 0, u, (size_t)r.un)) || (r.h && !rd(record, 0, e->bytes, (size_t)r.h)) ||
        !deflate_with(u, r.un, r.level, r.wbits, r.mem, r.strat, NULL, 0, e->bytes + r.h, r.sn, &made) || made != r.sn) {
        seterr(err, errlen, "zlibwrap: the record's zlib setting does not make its stream (%llu bytes, not %llu)", (unsigned long long)made, (unsigned long long)r.sn);
        free(u); free(e->bytes); free(e);
        return NULL;
    }
    free(u);
    e->n = r.h + r.sn;
    return e;
}

static int v2_encode(void *v, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    zs_enc *e = v;
    if (e->v1) return V1->encode(e->e1, at, buf, n, err, errlen);
    if (at > e->n || n > e->n - at) { seterr(err, errlen, "zlibwrap: a read past the end"); return VG_ERR; }
    memcpy(buf, e->bytes + at, n);
    return VG_OK;
}

static void v2_encoder_close(void *v)
{
    zs_enc *e = v;
    if (!e) return;
    if (e->v1) V1->encoder_close(e->e1);
    free(e->bytes);
    free(e);
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t v2_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_zlibwrap2 = {
    VG_PLUGIN_ABI, "ZLIBWRAP", 2,
    "a header then one zlib or raw deflate stream to the end, as version 1, or a zlib stream ending in a sync flush with no end (Bejeweled's drm.swf): its decoded bytes",
    v2_recognise, v2_list, v2_decode, v2_encoded_size, v2_encoder_open, v2_encode, v2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = v2_record_kept
};

/* ---- record_kept (vgplugin.h): a ZLIBWRAP/2 record is the header and a zlib setting (layout and parameters): 0; any other
 * record is version 1's, counted by version 1 ---- */
static uint64_t v2_record_kept(const vg_reader *record)
{
    zs_rec r;
    unsigned char t[ZS_TRAILER];
    int is2 = record->size >= ZS_TRAILER && rd(record, record->size - ZS_TRAILER, t, ZS_TRAILER) && !memcmp(t + 24, ZS_MAGIC, 8);
    if (!is2) return V1->record_kept ? V1->record_kept(record) : UINT64_MAX;
    vg_reader none = { NULL, le64(t + 8), NULL };   /* the content's size as the trailer states it: never read */
    return zs_read(&none, record, &r) ? 0 : UINT64_MAX;
}

/* VERSION 3 (arc-deflatezoo, 29 December): version 2's two kinds of file with no fallback. A header and one zlib or raw
 * deflate stream to the end (version 1's kind) is made again by the zlib family, now searched with zlib 1.0's engines
 * too (VGZ_OLD_ZLIB: zold.c's block truncation every 4096 symbols, with and without the later cap at the input's end),
 * or the file is refused: never a stream kept. Claw's levels (1997, Monolith's WAP32 editor: CLAW.REZ's
 * LEVEL1..14/WORLDS/WORLD.WWD, one zlib stream of the planes each) are zlib 1.0 at level 6 and memLevel 8: version 1
 * keeps the nine whose second block ends at 4096 symbols (2,529 bytes for LEVEL10), version 3 makes all fourteen from
 * their setting. The stream with no end (version 2's kind) as version 2. Record layouts: version 1's ZLIBWRAP/1 (its
 * family units may name engines 1 and 2) and version 2's ZLIBWRAP/2; the encoder is version 2's, and it refuses a
 * ZLIBWRAP/1 record that keeps a stream. record_kept: 0 for both layouts as version 3 writes them. */
int vg_zwrap_decode3(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen);

static int v3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (V1->recognise(c)) return vg_zwrap_decode3(c, content, record, err, errlen);
    return v2_decode(c, content, record, err, errlen);
}

static void *v3_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    const uint64_t k = v2_record_kept(record);
    if (k != 0) { seterr(err, errlen, "zlibwrap: the record keeps %llu bytes (a fallback): version 3 closes no fallback", (unsigned long long)k); return NULL; }
    return v2_encoder_open(content, record, err, errlen);
}

const vg_plugin vg_plugin_zlibwrap3 = {
    VG_PLUGIN_ABI, "ZLIBWRAP", 3,
    "a header then one zlib or raw deflate stream to the end, made again exactly by the zlib family (zlib 1.0's engines "
    "among them) or refused, or a zlib stream ending in a sync flush with no end, as version 2",
    v2_recognise, v2_list, v3_decode, v2_encoded_size, v3_encoder_open, v2_encode, v2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = v2_record_kept
};
