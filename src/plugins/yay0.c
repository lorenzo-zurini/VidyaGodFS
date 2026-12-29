/* yay0.c - the YAY0 format plugin, versions 1 and 2 (vgplugin.h): Nintendo's Yay0 compressed files (the GameCube IPL's fonts
 * Dolphin ships as Sys/GC/font_western.bin and font_japanese.bin; N64 and GameCube games' data). It reads no side inputs.
 *
 * THE FORMAT (big-endian). "Yay0", the decoded size, the offset of the LINK table, the offset of the BYTE table; the
 * MASK words follow the 16-byte head. Decoding reads a 32-bit mask word whenever the last one is used up and takes its
 * bits high first: a set bit copies the next byte of the byte table, a clear bit reads the next 16-bit link NRRR (the
 * distance RRR + 1 back, the length N + 2, or with N 0 the next byte of the byte table + 18), until the decoded size is
 * reached. The tables are three streams the decoder reads side by side; an encoder may stop the mask stream inside its
 * last word (Dolphin's fonts: the link table starts 1 or 2 bytes into the last mask word, which the decoder still reads
 * whole), and bytes may follow the byte table's last used byte.
 *
 * Nintendo's encoder is closed and Yay0's encoders are not unique, so the record keeps every byte the decoded data does
 * not give back: the mask and link tables as they are, and of the byte table only what is not a literal (the long
 * matches' length bytes), then whatever follows its last used byte. Any Yay0 file is made again exactly from them.
 *
 * MEMBER: one file, "data", the decoded bytes (VG_IN_CONTENT, the whole content).
 *
 * RECORD LAYOUT YAY0/1: the 16-byte head; the bytes [16, link) (mask words) and [link, bytes) (link table) as they are;
 * the long matches' length bytes, in order; the bytes after the byte table's last used byte; then a 24-byte trailer:
 * "VGYAY0R1", the container's size and the number of length bytes (64-bit little-endian).
 *
 * Recognised: "Yay0", 16 <= link <= bytes <= the file's size, a decoded size of at most YAY0_MAX. A file that does not
 * decode within its tables is refused. Decode, encoder: in memory (at most YAY0_MAX bytes each way).
 *
 * VERSION 2 keeps NOTHING of a stream Nintendo's Yay0 encoder made (the GameCube IPL fonts': found from their output):
 * at each position the longest match of 3 to 273 bytes within the 4,096 bytes before it, the nearest of equally long
 * ones, never reaching the decoded data's last byte (so the last byte is always a literal); the mask bits written as
 * bytes, ceil(ops / 8) of them (the link table starting right after, even inside the last 32-bit word), unused mask bits
 * zero, the byte table ending the file. Such a file is made again from its decoded bytes alone; any other is kept as
 * version 1 keeps it. Version 1 is unchanged.
 *
 * RECORD LAYOUT YAY0/2: (kind 1) the 16-byte head, or (kind 0) YAY0/1's record without its trailer; then a 24-byte
 * trailer: "VGYAY0R2", the container's size and the kind (64-bit little-endian).
 *
 * VERSION 3 (arc-smallclosed2, 12-29) keeps no table of any stream: a file is made again from its decoded bytes by one of
 * two encoders, or REFUSED (no fallback, USER 12-28). Kind 1 is version 2's (the GameCube IPL fonts': its exact path,
 * carried). Kind 2 is the GAMECUBE SDK's encoder, which Luigi's Mansion's 477 .szp files were all made by (found by
 * differential testing on their output: every file made again, bit for bit, from its decoded bytes alone). Its
 * choices are the ones decomp projects describe for Nintendo's N64 and GameCube Yay0 tool (crunch64, MIT, read for the
 * rule only; nothing adapted): at each position the longest match of 3 to 273 bytes within the 4,096 before it, the
 * EARLIEST of equally long ones (the window walked from its oldest byte, stopping at the first match of the longest
 * length allowed), a match free to reach the data's last byte; when a match is found, the match one byte later is
 * looked at too, and when it is at least 2 bytes longer a literal goes first and that match follows (taken as found,
 * with no further look). The mask bits as whole 32-bit words (unused bits zero), then the link table, then the byte
 * table. Either kind may be followed by zero bytes up to the container's size (Luigi's Mansion pads 377 of its files
 * to a multiple of 32 bytes; the other 100 end where the byte table ends).
 *
 * RECORD LAYOUT YAY0/3 (40 bytes): the 16-byte head; then a 24-byte trailer: "VGYAY0R3", the container's size and the
 * kind (1 or 2), 64-bit little-endian. record_kept: 0 for such a record, UINT64_MAX otherwise. Seeking: a file is made
 * whole (a single stream with no restart point; at most YAY0_MAX bytes).
 */
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define YAY0_MAX (256u << 20)
#define TRAILER 24u
static const unsigned char MAGIC[8] = { 'V', 'G', 'Y', 'A', 'Y', '0', 'R', '1' };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint64_t rd64(const unsigned char *p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = v << 8 | p[i]; return v; }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

/* a write of n bytes (none when n is 0: a writer is never called with nothing) */
static int put(vg_writer *w, const void *p, size_t n) { return n ? w->write(w->ctx, p, n) : VG_OK; }

static int rdall(const vg_reader *r, uint64_t at, unsigned char *buf, uint64_t n)
{
    while (n) {
        const size_t k = n < (1u << 20) ? (size_t)n : (1u << 20);
        if (at > r->size || k > r->size - at || r->read(r->ctx, at, buf, k) != VG_OK) return VG_ERR;
        at += k; buf += k; n -= k;
    }
    return VG_OK;
}

typedef struct head { uint32_t dn, link, bytes; } head;

static int head_of(const vg_reader *c, head *h)
{
    unsigned char b[16];
    if (c->size < 16 || c->size > YAY0_MAX || c->read(c->ctx, 0, b, 16) != VG_OK || memcmp(b, "Yay0", 4) != 0) return -1;
    h->dn = be32(b + 4);
    h->link = be32(b + 8);
    h->bytes = be32(b + 12);
    if (h->dn > YAY0_MAX || h->link < 16 || h->link > h->bytes || h->bytes > c->size) return -1;
    return 0;
}

static int yay0_recognise(const vg_reader *c)
{
    head h;
    return head_of(c, &h) == 0;
}

static int yay0_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    head h;
    if (head_of(c, &h) != 0) { seterr(err, errlen, "yay0: not a Yay0 file"); return VG_ERR; }
    vg_extent x = { 0, h.dn };
    vg_member m = { "data", h.dn, VG_FILE, VG_IN_CONTENT, NULL, h.dn ? 1 : 0, &x };
    const int r = fn(user, &m);
    return r == VG_STOP ? VG_OK : r;
}

/* Runs the streams of f[0, n) (head h). dec: the decoded bytes (made here when make, else given and checked as each
 * literal is taken from the byte table, or written there when rebuild: the byte table is then made from them and the
 * length bytes len[]). Returns the byte table's first unused place, or 0: the streams do not decode (err set). */
static uint64_t run(unsigned char *f, uint64_t n, const head *h, unsigned char *dec, int mode, unsigned char *len, uint64_t nlen,
                    uint64_t *lens, char *err, size_t errlen)
{
    enum { MAKE = 0, REBUILD = 1 };
    uint64_t mp = 16, lp = h->link, bp = h->bytes, out = 0, nl = 0;
    uint32_t mask = 0;
    int bits = 0;
    while (out < h->dn) {
        if (!bits) {
            if (mp + 4 > n) { seterr(err, errlen, "yay0: the mask words run past the file"); return 0; }
            mask = be32(f + mp);
            mp += 4;
            bits = 32;
        }
        if (mask & 0x80000000u) {
            if (bp >= n) { seterr(err, errlen, "yay0: the byte table runs past the file"); return 0; }
            if (mode == MAKE) dec[out] = f[bp];
            else f[bp] = dec[out];
            ++bp; ++out;
        } else {
            if (lp + 2 > h->bytes) { seterr(err, errlen, "yay0: the link table runs past its end"); return 0; }
            const unsigned l = (unsigned)f[lp] << 8 | f[lp + 1];
            lp += 2;
            const uint64_t dist = (l & 0xFFFu) + 1;
            uint64_t k = l >> 12;
            if (k == 0) {
                if (bp >= n) { seterr(err, errlen, "yay0: the byte table runs past the file"); return 0; }
                if (mode == REBUILD) {
                    if (nl >= nlen) { seterr(err, errlen, "yay0: the record holds too few length bytes"); return 0; }
                    f[bp] = len[nl];
                } else if (len) len[nl] = f[bp];
                ++nl;
                k = (uint64_t)f[bp++] + 18;
            } else k += 2;
            if (dist > out || k > h->dn - out) { seterr(err, errlen, "yay0: a match reaches outside the decoded bytes"); return 0; }
            if (mode == MAKE) for (uint64_t i = 0; i < k; ++i, ++out) dec[out] = dec[out - dist];
            else out += k;
        }
        mask <<= 1;
        --bits;
    }
    if (mode == REBUILD && nl != nlen) { seterr(err, errlen, "yay0: the record holds more length bytes than the streams use"); return 0; }
    *lens = nl;
    return bp;
}

static int yay0_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    head h;
    if (head_of(c, &h) != 0) { seterr(err, errlen, "yay0: not a Yay0 file"); return VG_ERR; }
    const uint64_t n = c->size;
    unsigned char *f = malloc((size_t)n), *dec = malloc(h.dn ? h.dn : 1), *len = malloc((size_t)n), *again = malloc((size_t)n);
    int rc = VG_ERR;
    uint64_t nl = 0, nl2 = 0, end;
    if (!f || !dec || !len || !again) { seterr(err, errlen, "yay0: out of memory"); goto out; }
    if (rdall(c, 0, f, n) != VG_OK) { seterr(err, errlen, "yay0: the file does not read"); goto out; }
    end = run(f, n, &h, dec, 0, len, 0, &nl, err, errlen);
    if (!end) goto out;
    /* the check: the file made again from what the record keeps and the decoded bytes */
    memcpy(again, f, h.bytes);
    memset(again + h.bytes, 0, (size_t)(n - h.bytes));
    memcpy(again + end, f + end, (size_t)(n - end));
    if (run(again, n, &h, dec, 1, len, nl, &nl2, err, errlen) != end || memcmp(again, f, (size_t)n) != 0) {
        if (!err || !*err) seterr(err, errlen, "yay0: the file is not made again");
        goto out;
    }
    unsigned char t[TRAILER];
    memcpy(t, MAGIC, 8);
    wr64(t + 8, n);
    wr64(t + 16, nl);
    if (put(content, dec, h.dn) != VG_OK || put(record, f, h.bytes) != VG_OK || put(record, len, (size_t)nl) != VG_OK
        || put(record, f + end, (size_t)(n - end)) != VG_OK || put(record, t, TRAILER) != VG_OK) { seterr(err, errlen, "yay0: a writer failed"); goto out; }
    rc = VG_OK;
out:
    free(f); free(dec); free(len); free(again);
    return rc;
}

typedef struct yenc { unsigned char *f; uint64_t n; } yenc;

/* the file made again whole (NULL with err set) */
static yenc *make(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char t[TRAILER];
    if (record->size < 16 + TRAILER || rdall(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, MAGIC, 8) != 0) {
        seterr(err, errlen, "yay0: not a YAY0/1 record");
        return NULL;
    }
    const uint64_t n = rd64(t + 8), nl = rd64(t + 16);
    unsigned char hb[16];
    if (n > YAY0_MAX || rdall(record, 0, hb, 16) != VG_OK) { seterr(err, errlen, "yay0: the record's sizes are out of bounds"); return NULL; }
    head h = { be32(hb + 4), be32(hb + 8), be32(hb + 12) };
    if (memcmp(hb, "Yay0", 4) != 0 || h.dn > YAY0_MAX || h.link < 16 || h.link > h.bytes || h.bytes > n || content->size != h.dn
        || nl > record->size || record->size - TRAILER < (uint64_t)h.bytes + nl) {
        seterr(err, errlen, "yay0: the record does not fit its content");
        return NULL;
    }
    const uint64_t tail = record->size - TRAILER - h.bytes - nl;
    yenc *e = calloc(1, sizeof *e);
    unsigned char *dec = malloc(h.dn ? h.dn : 1), *len = malloc(nl ? (size_t)nl : 1);
    if (e) e->f = calloc(1, n ? (size_t)n : 1);
    uint64_t used = 0;
    if (!e || !e->f || !dec || !len) { seterr(err, errlen, "yay0: out of memory"); goto fail; }
    e->n = n;
    if (rdall(record, 0, e->f, h.bytes) != VG_OK || rdall(record, h.bytes, len, nl) != VG_OK || rdall(content, 0, dec, h.dn) != VG_OK) {
        seterr(err, errlen, "yay0: the record or content does not read");
        goto fail;
    }
    const uint64_t end = run(e->f, n, &h, dec, 1, len, nl, &used, err, errlen);
    if (!end) goto fail;
    if (n - end != tail) { seterr(err, errlen, "yay0: the record's tail does not end the file"); goto fail; }
    if (rdall(record, h.bytes + nl, e->f + end, tail) != VG_OK) { seterr(err, errlen, "yay0: the record does not read"); goto fail; }
    free(dec); free(len);
    return e;
fail:
    free(dec); free(len);
    if (e) free(e->f);
    free(e);
    return NULL;
}

static uint64_t yay0_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    yenc *e = make(content, record, err, errlen);
    if (!e) return UINT64_MAX;
    const uint64_t n = e->n;
    free(e->f);
    free(e);
    return n;
}

static void *yay0_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return make(content, record, err, errlen);
}

static int yay0_encode(void *encoder, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    yenc *e = encoder;
    if (at > e->n || n > e->n - at) { seterr(err, errlen, "yay0: a read past the file's end"); return VG_ERR; }
    memcpy(buf, e->f + at, n);
    return VG_OK;
}

static void yay0_encoder_close(void *encoder)
{
    yenc *e = encoder;
    if (!e) return;
    free(e->f);
    free(e);
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t yay0_record_kept(const vg_reader *record);
static uint64_t yay02_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_yay0 = {
    VG_PLUGIN_ABI, "YAY0", 1,
    "Nintendo Yay0 (GameCube IPL fonts, N64 and GameCube data): the decoded file, the mask and link tables kept as they are",
    yay0_recognise, yay0_list, yay0_decode, yay0_encoded_size, yay0_encoder_open, yay0_encode, yay0_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = yay0_record_kept
};

/* ---- version 2: Nintendo's encoder ------------------------------------------------------------------------------ */

static const unsigned char MAGIC2[8] = { 'V', 'G', 'Y', 'A', 'Y', '0', 'R', '2' };
#define NIN_WINDOW 0x1000u
#define NIN_MAX 273u
#define NH(p) ((((uint32_t)(p)[0] << 16) ^ ((uint32_t)(p)[1] << 8) ^ (p)[2]) * 2654435761u >> 16)

/* The file Nintendo's encoder makes of d[0, n) (malloc'd, its size in *fn), or NULL (out of memory). Matches by hash
 * chains over 3-byte prefixes, newest first (the nearest of equally long matches wins), within the window. */
static unsigned char *nin_make(const unsigned char *d, size_t n, size_t *fn)
{
    uint32_t *hh = malloc(65536 * sizeof *hh), *prev = malloc((n ? n : 1) * sizeof *prev);
    unsigned char *mask = calloc(n / 8 + 2, 1), *link = malloc(n * 2 / 3 + 4), *bytes = malloc(n + 4), *f = NULL;
    if (!hh || !prev || !mask || !link || !bytes) goto out;
    for (int i = 0; i < 65536; ++i) hh[i] = UINT32_MAX;
    size_t nops = 0, nl = 0, nb = 0, pos = 0, ins = 0;
    while (pos < n) {
        for (; ins < pos && ins + 3 <= n; ++ins) { const uint32_t h = NH(d + ins); prev[ins] = hh[h]; hh[h] = (uint32_t)ins; }
        size_t best = 0, mp = 0;
        /* never to the last byte: a match ends at n - 1 at most */
        const size_t lim = n - pos > 1 ? (n - pos - 1 < NIN_MAX ? n - pos - 1 : NIN_MAX) : 0;
        if (lim >= 3) {
            const size_t start = pos > NIN_WINDOW ? pos - NIN_WINDOW : 0;
            for (uint32_t c = hh[NH(d + pos)]; c != UINT32_MAX && c >= start; c = prev[c]) {
                const unsigned char *a = d + c, *b = d + pos;
                if (best && a[best] != b[best]) continue;
                size_t L = 0;
                while (L < lim && a[L] == b[L]) ++L;
                if (L > best) { best = L; mp = c; if (best == lim) break; }
            }
        }
        if (best >= 3) {
            const size_t dist = pos - mp - 1;
            if (best >= 18) { link[nl++] = (unsigned char)(dist >> 8); link[nl++] = (unsigned char)dist; bytes[nb++] = (unsigned char)(best - 18); }
            else { link[nl++] = (unsigned char)(((best - 2) << 4) | (dist >> 8)); link[nl++] = (unsigned char)dist; }
            pos += best;
        } else {
            mask[nops / 8] |= (unsigned char)(0x80u >> (nops % 8));
            bytes[nb++] = d[pos++];
        }
        ++nops;
    }
    const size_t nm = (nops + 7) / 8;
    *fn = 16 + nm + nl + nb;
    f = malloc(*fn);
    if (!f) goto out;
    memcpy(f, "Yay0", 4);
    const uint32_t v[3] = { (uint32_t)n, (uint32_t)(16 + nm), (uint32_t)(16 + nm + nl) };
    for (int k = 0; k < 3; ++k) { f[4 + 4 * k] = (unsigned char)(v[k] >> 24); f[5 + 4 * k] = (unsigned char)(v[k] >> 16); f[6 + 4 * k] = (unsigned char)(v[k] >> 8); f[7 + 4 * k] = (unsigned char)v[k]; }
    memcpy(f + 16, mask, nm);
    memcpy(f + 16 + nm, link, nl);
    memcpy(f + 16 + nm + nl, bytes, nb);
out:
    free(hh); free(prev); free(mask); free(link); free(bytes);
    return f;
}

/* a reader of the first n bytes of another */
typedef struct prefix { const vg_reader *r; } prefix;
static int prefix_read(void *ctx, uint64_t at, void *buf, size_t n) { const prefix *p = ctx; return p->r->read(p->r->ctx, at, buf, n); }

static int yay02_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    head h;
    if (head_of(c, &h) != 0) { seterr(err, errlen, "yay0: not a Yay0 file"); return VG_ERR; }
    unsigned char *f = malloc((size_t)c->size), *dec = malloc(h.dn ? h.dn : 1);
    int rc = VG_ERR;
    if (!f || !dec) { seterr(err, errlen, "yay0: out of memory"); goto out; }
    if (rdall(c, 0, f, c->size) != VG_OK) { seterr(err, errlen, "yay0: the file does not read"); goto out; }
    uint64_t nl = 0;
    unsigned char *lens = malloc((size_t)c->size);
    if (!lens) { seterr(err, errlen, "yay0: out of memory"); goto out; }
    const uint64_t end = run(f, c->size, &h, dec, 0, lens, 0, &nl, err, errlen);
    free(lens);
    if (!end) goto out;
    size_t mn = 0;
    unsigned char *m = nin_make(dec, h.dn, &mn);
    const int made = m && mn == c->size && !memcmp(m, f, mn);
    free(m);
    unsigned char t[24];
    memcpy(t, MAGIC2, 8);
    wr64(t + 8, c->size);
    wr64(t + 16, made ? 1 : 0);
    if (made) {
        if (put(content, dec, h.dn) != VG_OK || put(record, f, 16) != VG_OK) { seterr(err, errlen, "yay0: a writer failed"); goto out; }
    } else if (yay0_decode(c, content, record, err, errlen) != VG_OK) goto out;   /* kind 0: version 1's record */
    if (put(record, t, 24) != VG_OK) { seterr(err, errlen, "yay0: a writer failed"); goto out; }
    rc = VG_OK;
out:
    free(f); free(dec);
    return rc;
}

static yenc *make2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char t[24];
    if (record->size < 24 || rdall(record, record->size - 24, t, 24) != VG_OK || memcmp(t, MAGIC2, 8) != 0) { seterr(err, errlen, "yay0: not a YAY0/2 record"); return NULL; }
    const uint64_t size = rd64(t + 8), kind = rd64(t + 16);
    if (kind == 1) {
        if (record->size != 16 + 24 || content->size > YAY0_MAX || size > YAY0_MAX) { seterr(err, errlen, "yay0: the record does not fit its content"); return NULL; }
        unsigned char hb[16], *dec = malloc(content->size ? (size_t)content->size : 1);
        if (!dec || rdall(record, 0, hb, 16) != VG_OK || rdall(content, 0, dec, content->size) != VG_OK) { free(dec); seterr(err, errlen, "yay0: the record or content does not read"); return NULL; }
        size_t fn = 0;
        unsigned char *f = nin_make(dec, (size_t)content->size, &fn);
        free(dec);
        if (!f || fn != size || memcmp(f, hb, 16) != 0) { free(f); seterr(err, errlen, "yay0: the file is not made again"); return NULL; }
        yenc *e = calloc(1, sizeof *e);
        if (!e) { free(f); seterr(err, errlen, "yay0: out of memory"); return NULL; }
        e->f = f;
        e->n = fn;
        return e;
    }
    if (kind != 0) { seterr(err, errlen, "yay0: a record of an unknown kind"); return NULL; }
    prefix p = { record };
    vg_reader v1 = { &p, record->size - 24, prefix_read };
    yenc *e = make(content, &v1, err, errlen);
    if (e && e->n != size) { free(e->f); free(e); seterr(err, errlen, "yay0: the record's sizes disagree"); return NULL; }
    return e;
}

static uint64_t yay02_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    yenc *e = make2(content, record, err, errlen);
    if (!e) return UINT64_MAX;
    const uint64_t n = e->n;
    free(e->f);
    free(e);
    return n;
}

static void *yay02_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return make2(content, record, err, errlen); }

const vg_plugin vg_plugin_yay02 = {
    VG_PLUGIN_ABI, "YAY0", 2,
    "Nintendo Yay0: the decoded file; a stream Nintendo's encoder made (the GameCube fonts') kept as nothing, any other as "
    "version 1 keeps it",
    yay0_recognise, yay0_list, yay02_decode, yay02_encoded_size, yay02_encoder_open, yay0_encode, yay0_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = yay02_record_kept
};

/* ---- record_kept (vgplugin.h). A YAY0/1 record keeps the stream's mask and link tables and the long matches' length
 * bytes (its parse: kept); the head and the bytes after the byte table are layout. A YAY0/2 record of kind 1 (Nintendo's
 * encoder makes the file: the head alone) is exact; of kind 0, YAY0/1's count. ---- */
static uint64_t yay0_kept1(const vg_reader *record)
{
    unsigned char t[TRAILER], hb[16];
    if (record->size < 16 + TRAILER || rdall(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, MAGIC, 8) != 0 ||
        rdall(record, 0, hb, 16) != VG_OK) return UINT64_MAX;
    const uint64_t n = rd64(t + 8), nl = rd64(t + 16);
    head h = { be32(hb + 4), be32(hb + 8), be32(hb + 12) };
    if (memcmp(hb, "Yay0", 4) != 0 || n > YAY0_MAX || h.dn > YAY0_MAX || h.link < 16 || h.link > h.bytes || h.bytes > n ||
        nl > record->size || record->size - TRAILER < (uint64_t)h.bytes + nl) return UINT64_MAX;
    return (h.bytes - 16) + nl;
}
static uint64_t yay0_record_kept(const vg_reader *record) { return yay0_kept1(record); }
static uint64_t yay02_record_kept(const vg_reader *record)
{
    unsigned char t[24];
    if (record->size < 24 || rdall(record, record->size - 24, t, 24) != VG_OK || memcmp(t, MAGIC2, 8) != 0) return UINT64_MAX;
    const uint64_t kind = rd64(t + 16);
    if (kind == 1) return record->size == 16 + 24 ? 0 : UINT64_MAX;
    if (kind != 0) return UINT64_MAX;
    prefix p = { record };
    vg_reader v1 = { &p, record->size - 24, prefix_read };
    return yay0_kept1(&v1);
}

/* ---- version 3 (arc-smallclosed2): the GameCube SDK's encoder too, no fallback ------------------------------------ */

static const unsigned char MAGIC3[8] = { 'V', 'G', 'Y', 'A', 'Y', '0', 'R', '3' };
#define SDK_HASH(p) ((((uint32_t)(p)[0] << 16) ^ ((uint32_t)(p)[1] << 8) ^ (p)[2]) * 2654435761u >> 16)

/* The SDK encoder's match finder: each 3-byte prefix's positions as a list, OLDEST FIRST (1-based, 0 ends it); entries
 * that fell out of the window are dropped from a list's front as the searches move on (they only move forward). */
typedef struct sdkwin { const unsigned char *d; size_t n, inserted; uint32_t *first, *last, *next; } sdkwin;

/* the earliest of the longest matches at pos (3..273 bytes, within 4,096 back): its length (0 when none), its place *mp */
static size_t sdk_find(sdkwin *w, size_t pos, size_t *mp)
{
    if (pos >= w->n) return 0;
    const size_t lim = w->n - pos < NIN_MAX ? w->n - pos : NIN_MAX;
    if (lim < 3) return 0;
    for (; w->inserted < pos; ++w->inserted) {
        const size_t p = w->inserted;
        if (p + 3 > w->n) break;
        const uint32_t h = SDK_HASH(w->d + p);
        w->next[p] = 0;
        if (w->last[h]) w->next[w->last[h] - 1] = (uint32_t)p + 1; else w->first[h] = (uint32_t)p + 1;
        w->last[h] = (uint32_t)p + 1;
    }
    const size_t start = pos > NIN_WINDOW ? pos - NIN_WINDOW : 0;
    const uint32_t h = SDK_HASH(w->d + pos);
    size_t best = 0;
    while (w->first[h] && w->first[h] - 1 < start) { w->first[h] = w->next[w->first[h] - 1]; if (!w->first[h]) w->last[h] = 0; }
    for (uint32_t c = w->first[h]; c && c - 1 < pos; c = w->next[c - 1]) {
        const unsigned char *a = w->d + c - 1, *b = w->d + pos;
        if (best && a[best] != b[best]) continue;   /* (it cannot be longer than the best: a hash's other prefixes too) */
        size_t L = 0;
        while (L < lim && a[L] == b[L]) ++L;
        if (L > best) { best = L; *mp = c - 1; if (best == lim) break; }
    }
    return best >= 3 ? best : 0;
}

/* The file the SDK encoder makes of d[0, n) (malloc'd, its size in *fn), or NULL (out of memory). */
static unsigned char *sdk_make(const unsigned char *d, size_t n, size_t *fn)
{
    sdkwin w = { d, n, 0, calloc(65536, sizeof(uint32_t)), calloc(65536, sizeof(uint32_t)), malloc((n ? n : 1) * sizeof(uint32_t)) };
    unsigned char *mask = calloc(n / 8 + 8, 1), *link = malloc(n * 2 / 3 + 8), *bytes = malloc(n + 8), *f = NULL;
    if (!w.first || !w.last || !w.next || !mask || !link || !bytes) goto out;
    size_t nops = 0, nl = 0, nb = 0, pos = 0;
    while (pos < n) {
        size_t mp = 0, len = sdk_find(&w, pos, &mp);
        if (len) {
            size_t mp1 = 0, len1 = sdk_find(&w, pos + 1, &mp1);
            if (len1 >= len + 2) {   /* a literal first, then the later match as found */
                mask[nops / 8] |= (unsigned char)(0x80u >> (nops % 8));
                bytes[nb++] = d[pos++];
                ++nops;
                len = len1; mp = mp1;
            }
            const size_t dist = pos - mp - 1;
            if (len >= 18) { link[nl++] = (unsigned char)(dist >> 8); link[nl++] = (unsigned char)dist; bytes[nb++] = (unsigned char)(len - 18); }
            else { link[nl++] = (unsigned char)(((len - 2) << 4) | (dist >> 8)); link[nl++] = (unsigned char)dist; }
            pos += len;
        } else {
            mask[nops / 8] |= (unsigned char)(0x80u >> (nops % 8));
            bytes[nb++] = d[pos++];
        }
        ++nops;
    }
    const size_t nm = (nops + 31) / 32 * 4;   /* whole 32-bit words */
    *fn = 16 + nm + nl + nb;
    f = calloc(*fn, 1);
    if (!f) goto out;
    memcpy(f, "Yay0", 4);
    const uint32_t v[3] = { (uint32_t)n, (uint32_t)(16 + nm), (uint32_t)(16 + nm + nl) };
    for (int k = 0; k < 3; ++k) { f[4 + 4 * k] = (unsigned char)(v[k] >> 24); f[5 + 4 * k] = (unsigned char)(v[k] >> 16); f[6 + 4 * k] = (unsigned char)(v[k] >> 8); f[7 + 4 * k] = (unsigned char)v[k]; }
    memcpy(f + 16, mask, (nops + 7) / 8);
    memcpy(f + 16 + nm, link, nl);
    memcpy(f + 16 + nm + nl, bytes, nb);
out:
    free(w.first); free(w.last); free(w.next); free(mask); free(link); free(bytes);
    return f;
}

/* the file of kind k (1: version 2's encoder; 2: the SDK's) for d[0, n), padded with zeros to size bytes; NULL when the
 * stream is longer than size (or out of memory) */
static unsigned char *make_kind(int k, const unsigned char *d, size_t n, uint64_t size)
{
    size_t fn = 0;
    unsigned char *f = k == 1 ? nin_make(d, n, &fn) : sdk_make(d, n, &fn);
    if (!f) return NULL;
    if (fn > size) { free(f); return NULL; }
    unsigned char *g = realloc(f, size ? (size_t)size : 1);
    if (!g) { free(f); return NULL; }
    memset(g + fn, 0, (size_t)(size - fn));
    return g;
}

static int yay03_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    head h;
    if (head_of(c, &h) != 0) { seterr(err, errlen, "yay0: not a Yay0 file"); return VG_ERR; }
    unsigned char *f = malloc((size_t)c->size), *dec = malloc(h.dn ? h.dn : 1), *lens = malloc((size_t)c->size + 1);
    int rc = VG_ERR, kind = 0;
    if (!f || !dec || !lens) { seterr(err, errlen, "yay0: out of memory"); goto out; }
    if (rdall(c, 0, f, c->size) != VG_OK) { seterr(err, errlen, "yay0: the file does not read"); goto out; }
    uint64_t nl = 0;
    if (!run(f, c->size, &h, dec, 0, lens, 0, &nl, err, errlen)) goto out;
    for (int k = 2; k >= 1 && !kind; --k) {
        unsigned char *m = make_kind(k, dec, h.dn, c->size);
        if (m && !memcmp(m, f, (size_t)c->size)) kind = k;
        free(m);
    }
    if (!kind) { seterr(err, errlen, "yay0: no encoder here makes this stream (neither the GameCube SDK's nor the IPL fonts' encoder, with zeros after)"); goto out; }
    unsigned char t[24];
    memcpy(t, MAGIC3, 8);
    wr64(t + 8, c->size);
    wr64(t + 16, (uint64_t)kind);
    if (put(content, dec, h.dn) != VG_OK || put(record, f, 16) != VG_OK || put(record, t, 24) != VG_OK) { seterr(err, errlen, "yay0: a writer failed"); goto out; }
    rc = VG_OK;
out:
    free(f); free(dec); free(lens);
    return rc;
}

static yenc *make3(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char t[24], hb[16];
    if (record->size != 16 + 24 || rdall(record, 16, t, 24) != VG_OK || memcmp(t, MAGIC3, 8) != 0 || rdall(record, 0, hb, 16) != VG_OK) {
        seterr(err, errlen, "yay0: not a YAY0/3 record");
        return NULL;
    }
    const uint64_t size = rd64(t + 8), kind = rd64(t + 16);
    if ((kind != 1 && kind != 2) || memcmp(hb, "Yay0", 4) != 0 || size > YAY0_MAX || content->size > YAY0_MAX || content->size != be32(hb + 4)) {
        seterr(err, errlen, "yay0: the record does not fit its content");
        return NULL;
    }
    unsigned char *dec = malloc(content->size ? (size_t)content->size : 1);
    if (!dec || rdall(content, 0, dec, content->size) != VG_OK) { free(dec); seterr(err, errlen, "yay0: the content does not read"); return NULL; }
    unsigned char *f = make_kind((int)kind, dec, (size_t)content->size, size);
    free(dec);
    if (!f || size < 16 || memcmp(f, hb, 16) != 0) { free(f); seterr(err, errlen, "yay0: the file is not made again"); return NULL; }
    yenc *e = calloc(1, sizeof *e);
    if (!e) { free(f); seterr(err, errlen, "yay0: out of memory"); return NULL; }
    e->f = f;
    e->n = size;
    return e;
}

static uint64_t yay03_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    yenc *e = make3(content, record, err, errlen);
    if (!e) return UINT64_MAX;
    const uint64_t n = e->n;
    free(e->f);
    free(e);
    return n;
}

static void *yay03_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return make3(content, record, err, errlen); }

static uint64_t yay03_record_kept(const vg_reader *record)
{
    unsigned char t[24], hb[16];
    if (record->size != 16 + 24 || rdall(record, 16, t, 24) != VG_OK || memcmp(t, MAGIC3, 8) != 0 || rdall(record, 0, hb, 16) != VG_OK ||
        memcmp(hb, "Yay0", 4) != 0) return UINT64_MAX;
    const uint64_t size = rd64(t + 8), kind = rd64(t + 16);
    return (kind == 1 || kind == 2) && size >= 16 && size <= YAY0_MAX ? 0 : UINT64_MAX;
}

const vg_plugin vg_plugin_yay03 = {
    VG_PLUGIN_ABI, "YAY0", 3,
    "Nintendo Yay0: the decoded file, made again by the GameCube SDK's encoder (Luigi's Mansion) or the IPL fonts' "
    "encoder, zeros after; any other stream refused (no tables kept)",
    yay0_recognise, yay0_list, yay03_decode, yay03_encoded_size, yay03_encoder_open, yay0_encode, yay0_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = yay03_record_kept
};
