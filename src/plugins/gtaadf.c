/* gtaadf.c - the GTAADF format plugin, version 1 (vgplugin.h): Grand Theft Auto: Vice City's radio stations
 * (the Audio folder's .adf files: EMOTION, ESPANT, FEVER, FLASH, KCHAT, VCPR, VROCK, WAVE, WILD), each an MP3 file with every byte XORed
 * with 0x22 (the game's own constant: what it undoes as it streams them). A coded wrapper around one file. It reads no
 * side inputs.
 *
 * CONTENT: the MP3 file (every byte XORed with 0x22 again). MEMBERS: one, "data".
 *
 * RECORD LAYOUT GTAADF/1: a 16-byte trailer, "VGGTADF1" and the container's size (64-bit little-endian). Nothing else:
 * the container is its content XORed with 0x22, byte for byte.
 *
 * Recognised: under the mask, an MPEG audio file: an ID3v2 tag (skipped by its size) or none, then an MPEG frame header
 * (the 11-bit sync, a version, layer III, a bitrate index 1 to 14, a sample rate index 0 to 2) whose frame is followed
 * by another frame header of the same version, layer and sample rate (or by the file's end). A plain MP3 is not one (its
 * sync bytes are not masked). Decode and encode stream the file in 1 MiB pieces (any size).
 */
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MASK 0x22u
#define PIECE (1u << 20)
#define TRAILER 16u
static const unsigned char MAGIC[8] = { 'V', 'G', 'G', 'T', 'A', 'D', 'F', '1' };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

static void unmask(unsigned char *p, size_t n) { for (size_t i = 0; i < n; ++i) p[i] ^= MASK; }

/* an MPEG audio frame header (layer III) at h: its frame's length, or 0 */
static uint32_t frame(const unsigned char *h, unsigned *key)
{
    static const uint16_t RATE1[15] = { 0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320 };
    static const uint16_t RATE2[15] = { 0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160 };
    static const uint32_t HZ[3] = { 44100, 48000, 32000 };
    if (h[0] != 0xFF || (h[1] & 0xE0) != 0xE0) return 0;
    unsigned ver = (h[1] >> 3) & 3, layer = (h[1] >> 1) & 3, br = h[2] >> 4, sr = (h[2] >> 2) & 3, pad = (h[2] >> 1) & 1;
    if (ver == 1 || layer != 1 || br == 0 || br == 15 || sr == 3) return 0;
    uint32_t hz = HZ[sr] >> (ver == 3 ? 0 : ver == 2 ? 1 : 2);
    uint32_t len = ver == 3 ? 144000u * RATE1[br] / hz + pad : 72000u * RATE2[br] / hz + pad;
    *key = ver << 4 | sr;
    return len;
}

static int head_ok(const vg_reader *c)
{
    unsigned char h[10];
    if (c->size < 8 || rd(c, 0, h, 10 <= c->size ? 10 : (size_t)c->size) != VG_OK) return 0;
    unmask(h, 10);
    uint64_t at = 0;
    if (c->size >= 10 && h[0] == 'I' && h[1] == 'D' && h[2] == '3' && !((h[6] | h[7] | h[8] | h[9]) & 0x80))
        at = 10 + ((uint64_t)h[6] << 21 | (uint64_t)h[7] << 14 | (uint64_t)h[8] << 7 | h[9]) + ((h[5] & 0x10) ? 10 : 0);
    unsigned char f[4], g[4];
    if (rd(c, at, f, 4) != VG_OK) return 0;
    unmask(f, 4);
    unsigned k1, k2;
    uint32_t len = frame(f, &k1);
    if (!len) return 0;
    if (at + len == c->size) return 1;
    if (rd(c, at + len, g, 4) != VG_OK) return 0;
    unmask(g, 4);
    return frame(g, &k2) && k1 == k2;
}

static int adf_recognise(const vg_reader *c) { return head_ok(c); }

static int adf_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (!head_ok(c)) { seterr(err, errlen, "gtaadf: not an MP3 masked with 0x22"); return VG_ERR; }
    vg_extent x = { 0, c->size };
    vg_member m = { "data", c->size, VG_FILE, VG_IN_CONTENT, NULL, c->size ? 1 : 0, &x };
    int r = fn(user, &m);
    return r == VG_STOP ? VG_OK : r;
}

static int adf_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (!head_ok(c)) { seterr(err, errlen, "gtaadf: not an MP3 masked with 0x22"); return VG_ERR; }
    unsigned char *b = malloc(PIECE);
    int rc = VG_ERR;
    if (!b) { seterr(err, errlen, "gtaadf: out of memory"); goto done; }
    for (uint64_t at = 0; at < c->size;) {
        size_t n = c->size - at < PIECE ? (size_t)(c->size - at) : PIECE;
        if (rd(c, at, b, n) != VG_OK) { seterr(err, errlen, "gtaadf: the file does not read"); goto done; }
        unmask(b, n);                     /* (its own inverse: encode masks the content again, so it is made exactly) */
        if (content->write(content->ctx, b, n) != VG_OK) { seterr(err, errlen, "gtaadf: the content cannot be written"); goto done; }
        at += n;
    }
    unsigned char t[TRAILER];
    memcpy(t, MAGIC, 8);
    for (int i = 0; i < 8; ++i) t[8 + i] = (unsigned char)(c->size >> (8 * i));
    if (record->write(record->ctx, t, TRAILER) != VG_OK) { seterr(err, errlen, "gtaadf: the record cannot be written"); goto done; }
    seterr(err, errlen, "gtaadf: unmasked");
    rc = VG_OK;
done:
    free(b);
    return rc;
}

static uint64_t trailer_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char t[TRAILER];
    if (record->size != TRAILER || rd(record, 0, t, TRAILER) != VG_OK || memcmp(t, MAGIC, 8)) {
        seterr(err, errlen, "gtaadf: the record does not read");
        return UINT64_MAX;
    }
    uint64_t n = 0;
    for (int i = 7; i >= 0; --i) n = n << 8 | t[8 + i];
    if (n != content->size) { seterr(err, errlen, "gtaadf: the record's size is not the content's"); return UINT64_MAX; }
    return n;
}

static uint64_t adf_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return trailer_size(content, record, err, errlen);
}

typedef struct { const vg_reader *content; uint64_t size; } aenc;

static void *adf_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    uint64_t n = trailer_size(content, record, err, errlen);
    if (n == UINT64_MAX) return NULL;
    aenc *e = malloc(sizeof *e);
    if (!e) { seterr(err, errlen, "gtaadf: out of memory"); return NULL; }
    e->content = content;
    e->size = n;
    return e;
}

static int adf_encode(void *encoder, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    aenc *e = encoder;
    if (at > e->size || n > e->size - at || rd(e->content, at, buf, n) != VG_OK) {
        seterr(err, errlen, "gtaadf: bytes past the file, or the content does not read");
        return VG_ERR;
    }
    unmask(buf, n);
    return VG_OK;
}

static void adf_encoder_close(void *encoder) { free(encoder); }

/* ---- arc-small5 (12-22): Vice City's radio stations ---- */
const vg_plugin vg_plugin_gtaadf = {
    VG_PLUGIN_ABI, "GTAADF", 1,
    "GTA Vice City .adf radio station (an MP3 with every byte XORed with 0x22): unmasked; record GTAADF/1",
    adf_recognise, adf_list, adf_decode, adf_encoded_size, adf_encoder_open, adf_encode, adf_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
