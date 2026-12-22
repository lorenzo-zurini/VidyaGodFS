/* yay0.c - the YAY0 format plugin, version 1 (vgplugin.h): Nintendo's Yay0 compressed files (the GameCube IPL's fonts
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

const vg_plugin vg_plugin_yay0 = {
    VG_PLUGIN_ABI, "YAY0", 1,
    "Nintendo Yay0 (GameCube IPL fonts, N64 and GameCube data): the decoded file, the mask and link tables kept as they are",
    yay0_recognise, yay0_list, yay0_decode, yay0_encoded_size, yay0_encoder_open, yay0_encode, yay0_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
