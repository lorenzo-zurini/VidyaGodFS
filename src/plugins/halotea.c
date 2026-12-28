/* halotea.c - the HALOTEA format plugin, version 1 (vgplugin.h): Halo: Combat Evolved's (Gearbox's PC port, 2003)
 * encrypted shader files: SHADERS/fx.bin and SHADERS/vsh.bin of Halo PC, SHADERS/EffectCollection_ps_1_1.enc, _1_4.enc
 * and _2_0.enc of Halo Custom Edition. Each is one file (a compiled effect or vertex shader collection) under TEA, with
 * the 128-bit key every copy of halo.exe and haloce.exe carries (KEY below, read from the 1.0.10 halo.exe's shader
 * loader, which decrypts the file and then checks its MD5; USER 12-14: keys a game ships may be used). The content is the
 * shader collection ("data"), plain program data under the 12-18 line. It reads no side inputs.
 *
 * THE FORMAT. The plaintext is the collection's bytes, then a TRAILER of 33 bytes: its MD5 in 32 lowercase hex digits
 * and a NUL. It is encrypted as 8-byte blocks, each two little-endian 32-bit words under TEA (32 cycles), every whole
 * block on its own (no chaining); when the size n is no multiple of 8, the last 8 bytes of the file (the end of the last
 * whole block, already encrypted, and the r = n mod 8 bytes after it) are encrypted once more as one block. The game
 * decrypts the other way: those last 8 bytes first, then every whole block.
 *
 * RECORD (layout HALOTEA/1, stable): "VGHTEA1\0" and one byte: 0 when the trailer is the content's MD5 as the game
 * writes it (it is made again from the content), 1 when it is not, the trailer's 33 bytes then following as they are.
 * 9 or 42 bytes. The container is the content's size + 33.
 *
 * The blocks do not chain, so encode reads only the blocks it makes; the encoder works out the last 8 bytes (and the
 * MD5, reading the content once) when it opens.
 *
 * Recognised: at least 41 bytes, and the last 33 decrypt to 32 lowercase hex digits and a NUL.
 */
#include "md5.h"
#include "tea.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TRAIL 33u
#define CHUNK 65536u
#define HEAD 9u

static const uint32_t KEY[4] = { 0x3FFFFFDDu, 0x00007FC3u, 0x000000E5u, 0x003FFFEFu };
static const unsigned char MAGIC[8] = { 'V', 'G', 'H', 'T', 'E', 'A', '1', 0 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void wr32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static void blk(unsigned char *p, int enc)
{
    uint32_t v[2] = { rd32(p), rd32(p + 4) };
    if (enc) vg_tea_encrypt(KEY, v);
    else vg_tea_decrypt(KEY, v);
    wr32(p, v[0]);
    wr32(p + 4, v[1]);
}

static void md5_hex(const unsigned char d[16], unsigned char out[TRAIL])
{
    static const char H[] = "0123456789abcdef";
    for (int i = 0; i < 16; ++i) {
        out[2 * i] = (unsigned char)H[d[i] >> 4];
        out[2 * i + 1] = (unsigned char)H[d[i] & 15];
    }
    out[32] = 0;
}

/* the trailer's plaintext (the file's last 33 bytes, decrypted) */
static int read_trailer(const vg_reader *c, unsigned char t[TRAIL])
{
    uint64_t n = c->size, L = n - n % 8, A = (n - TRAIL) / 8 * 8;
    unsigned char b[48];
    size_t k = (size_t)(n - A);
    if (n < TRAIL + 8 || k > sizeof b || c->read(c->ctx, A, b, k) != VG_OK) return 0;
    if (n % 8) blk(b + k - 8, 0);
    for (uint64_t at = A; at < L; at += 8) blk(b + (at - A), 0);
    memcpy(t, b + (k - TRAIL), TRAIL);
    return 1;
}

static int hexy(const unsigned char t[TRAIL])
{
    for (int i = 0; i < 32; ++i)
        if (!((t[i] >= '0' && t[i] <= '9') || (t[i] >= 'a' && t[i] <= 'f'))) return 0;
    return t[32] == 0;
}

static int ht_recognise(const vg_reader *c)
{
    unsigned char t[TRAIL];
    return read_trailer(c, t) && hexy(t);
}

static int ht_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (!ht_recognise(c)) { seterr(err, errlen, "halotea: its last 33 bytes do not decrypt to an MD5 in hex"); return VG_ERR; }
    uint64_t n = c->size - TRAIL;
    vg_extent e = { 0, n };
    vg_member m = { "data", n, VG_FILE, VG_IN_CONTENT, NULL, 1, &e };
    int r = fn(user, &m);
    return r == VG_STOP ? VG_OK : r;
}

static int ht_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (!ht_recognise(c)) { seterr(err, errlen, "halotea: its last 33 bytes do not decrypt to an MD5 in hex"); return VG_ERR; }
    const uint64_t n = c->size, m = n - TRAIL, L = n - n % 8;
    const unsigned r = (unsigned)(n % 8);
    unsigned char win[8], dw[8] = { 0 }, trail[TRAIL];
    if (r) {                                                   /* the last 8 bytes first, as the game does */
        if (c->read(c->ctx, n - 8, win, 8) != VG_OK) { seterr(err, errlen, "halotea: the file does not read"); return VG_ERR; }
        memcpy(dw, win, 8);
        blk(dw, 0);
    }
    unsigned char *buf = malloc(CHUNK);
    if (!buf) { seterr(err, errlen, "halotea: out of memory"); return VG_ERR; }
    vg_md5 h;
    vg_md5_init(&h);
    int rc = VG_ERR;
    for (uint64_t at = 0; at < L;) {
        size_t k = L - at < CHUNK ? (size_t)(L - at) : CHUNK;
        if (c->read(c->ctx, at, buf, k) != VG_OK) { seterr(err, errlen, "halotea: the file does not read"); goto done; }
        if (r && at + k == L) memcpy(buf + k - (8 - r), dw, 8 - r);      /* (the last whole block's end, as it was) */
        for (size_t i = 0; i < k; i += 8) blk(buf + i, 0);     /* (TEA is one to one: every block encrypts back) */
        uint64_t body = at < m ? (m - at < k ? m - at : k) : 0;
        if (body) {
            vg_md5_update(&h, buf, (size_t)body);
            if (content->write(content->ctx, buf, (size_t)body) != VG_OK) { seterr(err, errlen, "halotea: out of room"); goto done; }
        }
        for (size_t i = (size_t)body; i < k; ++i) trail[at + i - m] = buf[i];
        at += k;
    }
    for (unsigned i = 0; i < r; ++i) trail[L + i - m] = dw[8 - r + i];
    unsigned char d[16], want[TRAIL], hd[HEAD];
    vg_md5_final(&h, d);
    md5_hex(d, want);
    memcpy(hd, MAGIC, 8);
    hd[8] = memcmp(want, trail, TRAIL) == 0 ? 0 : 1;
    if (record->write(record->ctx, hd, HEAD) != VG_OK || (hd[8] && record->write(record->ctx, trail, TRAIL) != VG_OK)) {
        seterr(err, errlen, "halotea: out of room");
        goto done;
    }
    rc = VG_OK;
done:
    free(buf);
    return rc;
}

typedef struct enc {
    const vg_reader *content;
    uint64_t m, n, L;
    unsigned r;
    unsigned char trail[TRAIL];
    unsigned char win[8];         /* the file's last 8 bytes (when n mod 8 is not 0) */
    unsigned char buf[CHUNK];
} enc;

static int read_record(const vg_reader *record, unsigned char h[HEAD + TRAIL], char *err, size_t errlen)
{
    if ((record->size != HEAD && record->size != HEAD + TRAIL) || record->read(record->ctx, 0, h, (size_t)record->size) != VG_OK || memcmp(h, MAGIC, 8) != 0) {
        seterr(err, errlen, "halotea: not its record");
        return 0;
    }
    if (h[8] > 1 || record->size != HEAD + (h[8] ? TRAIL : 0)) { seterr(err, errlen, "halotea: a damaged record"); return 0; }
    return 1;
}

static uint64_t ht_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char h[HEAD + TRAIL];
    if (!read_record(record, h, err, errlen)) return UINT64_MAX;
    if (content->size < 8 || content->size > UINT64_MAX - TRAIL) { seterr(err, errlen, "halotea: the content is not one of its sizes"); return UINT64_MAX; }
    return content->size + TRAIL;
}

/* plaintext bytes [at, at + k) (the content's, then the trailer's) */
static int plain(enc *e, uint64_t at, unsigned char *p, size_t k)
{
    size_t body = at < e->m ? (size_t)(e->m - at < k ? e->m - at : k) : 0;
    if (body && e->content->read(e->content->ctx, at, p, body) != VG_OK) return 0;
    for (size_t i = body; i < k; ++i) p[i] = e->trail[at + i - e->m];
    return 1;
}

static void *ht_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char h[HEAD + TRAIL];
    if (ht_encoded_size(content, record, err, errlen) == UINT64_MAX || !read_record(record, h, err, errlen)) return NULL;
    enc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "halotea: out of memory"); return NULL; }
    e->content = content;
    e->m = content->size;
    e->n = e->m + TRAIL;
    e->r = (unsigned)(e->n % 8);
    e->L = e->n - e->r;
    if (h[8]) memcpy(e->trail, h + HEAD, TRAIL);
    else {
        vg_md5 s;
        vg_md5_init(&s);
        for (uint64_t at = 0; at < e->m;) {
            size_t k = e->m - at < CHUNK ? (size_t)(e->m - at) : CHUNK;
            if (content->read(content->ctx, at, e->buf, k) != VG_OK) { seterr(err, errlen, "halotea: the content does not read"); free(e); return NULL; }
            vg_md5_update(&s, e->buf, k);
            at += k;
        }
        unsigned char d[16];
        vg_md5_final(&s, d);
        md5_hex(d, e->trail);
    }
    if (e->r) {                                       /* the last whole block encrypted, then the last 8 bytes again */
        unsigned char b[16];
        if (!plain(e, e->L - 8, b, 8 + e->r)) { seterr(err, errlen, "halotea: the content does not read"); free(e); return NULL; }
        blk(b, 1);
        memcpy(e->win, b + e->r, 8);
        blk(e->win, 1);
    }
    return e;
}

static int ht_encode(void *hd, uint64_t at, void *out, size_t n, char *err, size_t errlen)
{
    enc *e = hd;
    if (at > e->n || n > e->n - at) { seterr(err, errlen, "halotea: a read past the end"); return VG_ERR; }
    unsigned char *o = out;
    uint64_t end = at + n, tailat = e->r ? e->n - 8 : e->n;
    while (at < end) {
        if (at >= tailat) {                           /* the last 8 bytes */
            size_t k = (size_t)(end - at);
            memcpy(o, e->win + (at - tailat), k);
            return VG_OK;
        }
        uint64_t b0 = at / 8 * 8, stop = end < tailat ? end : tailat, b1 = (stop + 7) / 8 * 8;
        if (b1 - b0 > CHUNK) b1 = b0 + CHUNK;
        if (b1 > e->L) b1 = e->L;
        if (!plain(e, b0, e->buf, (size_t)(b1 - b0))) { seterr(err, errlen, "halotea: the content does not read"); return VG_ERR; }
        for (uint64_t i = 0; i < b1 - b0; i += 8) blk(e->buf + i, 1);
        uint64_t to = b1 < stop ? b1 : stop;
        memcpy(o, e->buf + (at - b0), (size_t)(to - at));
        o += to - at;
        at = to;
    }
    return VG_OK;
}

static void ht_encoder_close(void *hd) { free(hd); }

const vg_plugin vg_plugin_halotea = {
    VG_PLUGIN_ABI,
    "HALOTEA",
    1,
    "Halo PC and Custom Edition's encrypted shader files (SHADERS/fx.bin, vsh.bin, EffectCollection_*.enc): TEA under the key the game ships, an MD5 trailer",
    ht_recognise,
    ht_list,
    ht_decode,
    ht_encoded_size,
    ht_encoder_open,
    ht_encode,
    ht_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
