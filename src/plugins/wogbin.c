/* wogbin.c - the WOGBIN format plugin, version 1 (vgplugin.h): World of Goo's (2D Boy, 2008-2013 builds) encrypted
 * text files, every *.xml.bin, *.level.bin, *.scene.bin and *.resrc.bin of the game (the levels, scenes, resource lists,
 * balls, islands, effects and the translated strings of properties/text.xml.bin). Each is one XML file under a layer
 * the game's own program removes with a key or schedule it ships in the clear (USER 12-14: such keys may be used). The
 * content is the XML file ("data.xml"); nothing here reads XML. It reads no side inputs. (The 2019 and later builds keep
 * plain .xml files and need nothing; the .binltl images are another plugin's.)
 *
 * TWO LAYERS, one per platform:
 *
 *   AES (Windows and Linux builds): AES-192 in CBC mode, the initialisation vector all zero, under the 24-byte key
 *   every copy of WorldOfGoo.exe carries (KEY below). The plaintext is the XML file, then what the tool's buffer held
 *   after it up to the next multiple of 16: the four 0xFD guard bytes of a debug heap followed by zeros or leftover
 *   bytes, cut at the multiple of 16 (so one to three 0xFD when the file ends 13 to 15 bytes into a block, and nothing
 *   at all when it ends on a block's end). The file is ceil(xml / 16) * 16 bytes. The XML ends at the first 0xFD of
 *   the last block (UTF-8 text holds no 0xFD); the bytes from there to the end (0 to 16) are the TAIL, kept in the
 *   record, so the container is made again bit for bit whatever they are.
 *
 *   XOR (Mac builds): a rolling byte mask. salt starts at (((n & 1) << 6) | ((n & 2) << 3) | (n & 4)) ^ 0xAB for a file
 *   of n bytes; each plaintext byte p is stored as c = p ^ salt, then salt = rotl8(salt, 1) ^ c. Nothing else: the
 *   file is exactly the XML's size.
 *
 * RECORD (layout WOGBIN/1, stable): "VGWOGB1\0", the layer (one byte: 0 AES, 1 XOR), the tail's length (one byte,
 * 0 to 16; 0 for XOR), the tail's bytes. 10 to 26 bytes. The container is content + tail bytes (AES, a multiple of
 * 16) or the content's size (XOR).
 *
 * Both layers chain through every earlier byte, so the encoder keeps where it is and, as it goes forward, a checkpoint
 * every 4096 blocks (the chain's state there); a read behind it starts again at the nearest checkpoint below.
 *
 * Recognised: AES when the size is a nonzero multiple of 16 and the first block decrypts to the start of a text file
 * ('<' after an optional UTF-8 byte order mark and white space, then no control characters but white space up to a
 * 0xFD, where a short XML's tail starts); else
 * XOR when the first bytes unmask to such a start.
 */
#include "aes.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CKPT 4096u                 /* blocks (16 bytes) between checkpoints */
#define BUFB 4096u                 /* blocks read at a time by decode */
#define HEAD 10u

enum { L_AES = 0, L_XOR = 1 };

static const unsigned char KEY[24] = { 0x0D, 0x06, 0x07, 0x07, 0x0C, 0x01, 0x08, 0x05, 0x06, 0x09, 0x09, 0x04,
                                       0x06, 0x0D, 0x03, 0x0F, 0x03, 0x06, 0x0E, 0x01, 0x0E, 0x02, 0x07, 0x0B };
static const unsigned char MAGIC[8] = { 'V', 'G', 'W', 'O', 'G', 'B', '1', 0 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static unsigned char xor_salt0(uint64_t n) { return (unsigned char)((((n & 1) << 6) | ((n & 2) << 3) | (n & 4)) ^ 0xAB); }
static unsigned char rotl8(unsigned char s) { return (unsigned char)((s << 1) | (s >> 7)); }

/* the start of a text file: '<' after an optional byte order mark and white space, then printable ASCII or white space
 * (up to the first 0xFD, where an AES file's XML ends and its tail starts, when `guard`) */
static int texty(const unsigned char *p, size_t n, int guard)
{
    size_t i = 0;
    if (n >= 3 && p[0] == 0xEF && p[1] == 0xBB && p[2] == 0xBF) i = 3;
    while (i < n && (p[i] == ' ' || p[i] == '\t' || p[i] == '\r' || p[i] == '\n')) ++i;
    if (i >= n || p[i] != '<') return 0;
    for (; i < n && !(guard && p[i] == 0xFD); ++i)
        if ((p[i] < 0x20 && p[i] != '\t' && p[i] != '\r' && p[i] != '\n') || p[i] >= 0x7F) return 0;
    return 1;
}

/* the layer, or -1 */
static int which_layer(const vg_reader *c)
{
    unsigned char b[16], p[16];
    const size_t k = 16;
    if (c->size < 16 || c->read(c->ctx, 0, b, k) != VG_OK) return -1;
    if (c->size % 16 == 0) {
        vg_aes a;
        vg_aes_init(&a, KEY, 24);
        vg_aes_decrypt(&a, b, p);
        if (texty(p, 16, 1)) return L_AES;
    }
    unsigned char s = xor_salt0(c->size);
    for (size_t i = 0; i < k; ++i) {
        p[i] = b[i] ^ s;
        s = rotl8(s) ^ b[i];
    }
    return texty(p, k, 0) ? L_XOR : -1;
}

static int wb_recognise(const vg_reader *c) { return which_layer(c) >= 0; }

/* AES: the last block's plaintext and where the XML ends in it */
static int aes_tail(const vg_reader *c, const vg_aes *a, unsigned char last[16], unsigned *tail)
{
    unsigned char b[32];
    uint64_t at = c->size >= 32 ? c->size - 32 : 0;
    size_t k = c->size >= 32 ? 32 : 16;
    if (c->read(c->ctx, at, b, k) != VG_OK) return 0;
    vg_aes_decrypt(a, b + k - 16, last);
    if (k == 32)
        for (int i = 0; i < 16; ++i) last[i] ^= b[i];
    unsigned t = 0;
    for (unsigned i = 0; i < 16; ++i)
        if (last[i] == 0xFD) { t = 16 - i; break; }
    *tail = t;
    return 1;
}

static int content_size(const vg_reader *c, int layer, uint64_t *n, char *err, size_t errlen)
{
    if (layer == L_XOR) { *n = c->size; return 1; }
    vg_aes a;
    unsigned char last[16];
    unsigned t;
    vg_aes_init(&a, KEY, 24);
    if (!aes_tail(c, &a, last, &t)) { seterr(err, errlen, "wogbin: the file does not read"); return 0; }
    *n = c->size - t;
    return 1;
}

static int wb_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    int layer = which_layer(c);
    uint64_t n;
    if (layer < 0) { seterr(err, errlen, "wogbin: neither World of Goo layer gives a text file"); return VG_ERR; }
    if (!content_size(c, layer, &n, err, errlen)) return VG_ERR;
    vg_extent e = { 0, n };
    vg_member m = { "data.xml", n, VG_FILE, VG_IN_CONTENT, NULL, n ? 1 : 0, &e };
    int r = fn(user, &m);
    return r == VG_STOP ? VG_OK : r;
}

static int wb_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    int layer = which_layer(c);
    uint64_t n;
    if (layer < 0) { seterr(err, errlen, "wogbin: neither World of Goo layer gives a text file"); return VG_ERR; }
    if (!content_size(c, layer, &n, err, errlen)) return VG_ERR;
    unsigned char *buf = malloc((size_t)BUFB * 16), *out = malloc((size_t)BUFB * 16);
    unsigned char h[HEAD + 16];
    size_t hn = HEAD;
    int rc = VG_ERR;
    if (!buf || !out) { seterr(err, errlen, "wogbin: out of memory"); goto done; }
    vg_aes a;
    vg_aes_init(&a, KEY, 24);
    unsigned char prev[16] = { 0 }, eprev[16] = { 0 }, salt = xor_salt0(c->size), esalt = salt;
    uint64_t written = 0;
    for (uint64_t at = 0; at < c->size;) {
        size_t k = c->size - at < (uint64_t)BUFB * 16 ? (size_t)(c->size - at) : (size_t)BUFB * 16;
        if (c->read(c->ctx, at, buf, k) != VG_OK) { seterr(err, errlen, "wogbin: the file does not read"); goto done; }
        if (layer == L_AES) {
            for (size_t i = 0; i < k; i += 16) {
                unsigned char *p = out + i, x[16];
                vg_aes_decrypt(&a, buf + i, p);
                for (int j = 0; j < 16; ++j) p[j] ^= prev[j];
                for (int j = 0; j < 16; ++j) x[j] = p[j] ^ eprev[j];   /* (the check: encrypted again, the same bytes) */
                vg_aes_encrypt(&a, x, eprev);
                if (memcmp(eprev, buf + i, 16) != 0) { seterr(err, errlen, "wogbin: block %llu does not encrypt back", (unsigned long long)((at + i) / 16)); goto done; }
                memcpy(prev, buf + i, 16);
            }
        } else {
            for (size_t i = 0; i < k; ++i) {
                out[i] = buf[i] ^ salt;
                salt = rotl8(salt) ^ buf[i];
                unsigned char x = out[i] ^ esalt;                     /* (the check: masked again) */
                if (x != buf[i]) { seterr(err, errlen, "wogbin: byte %llu does not mask back", (unsigned long long)(at + i)); goto done; }
                esalt = rotl8(esalt) ^ x;
            }
        }
        uint64_t take = k;
        if (written + take > n) take = n > written ? n - written : 0;
        if (take && content->write(content->ctx, out, (size_t)take) != VG_OK) { seterr(err, errlen, "wogbin: out of room"); goto done; }
        if (take < k) {                                                  /* the tail (the last block's end) */
            memcpy(h + HEAD, out + take, k - take);
            hn = HEAD + (k - take);
        }
        written += take;
        at += k;
    }
    memcpy(h, MAGIC, 8);
    h[8] = (unsigned char)layer;
    h[9] = (unsigned char)(hn - HEAD);
    if (record->write(record->ctx, h, hn) != VG_OK) { seterr(err, errlen, "wogbin: out of room"); goto done; }
    rc = VG_OK;
done:
    free(buf);
    free(out);
    return rc;
}

typedef struct enc {
    const vg_reader *content;
    int layer;
    unsigned tail;
    unsigned char tailb[16];
    uint64_t n, size;
    vg_aes a;
    uint64_t next;              /* AES: the next block the chain is at; XOR: the next byte */
    unsigned char prev[16];     /* AES: the ciphertext block before it; XOR: prev[0] is the salt */
    unsigned char *ck;          /* the chain's state at every CKPT-th block (16 bytes, or the salt), as reached */
    uint64_t nck, have;         /* room, and how many are known (checkpoint k: block or byte k * CKPT, k >= 1) */
} enc;

static int read_record(const vg_reader *record, unsigned char h[HEAD + 16], char *err, size_t errlen)
{
    if (record->size < HEAD || record->size > HEAD + 16 || record->read(record->ctx, 0, h, (size_t)record->size) != VG_OK || memcmp(h, MAGIC, 8) != 0) {
        seterr(err, errlen, "wogbin: not its record");
        return 0;
    }
    if (h[8] > L_XOR || h[9] > 16 || record->size != HEAD + h[9] || (h[8] == L_XOR && h[9])) { seterr(err, errlen, "wogbin: a damaged record"); return 0; }
    return 1;
}

static uint64_t wb_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char h[HEAD + 16];
    if (!read_record(record, h, err, errlen)) return UINT64_MAX;
    if (content->size > UINT64_MAX - 16) { seterr(err, errlen, "wogbin: too big"); return UINT64_MAX; }
    uint64_t size = content->size + h[9];
    if (h[8] == L_AES && (size % 16 || size == 0)) { seterr(err, errlen, "wogbin: the record's tail does not end the content on a block"); return UINT64_MAX; }
    if (h[8] == L_XOR && size == 0) { seterr(err, errlen, "wogbin: no content"); return UINT64_MAX; }
    return size;
}

static void *wb_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char h[HEAD + 16];
    uint64_t size = wb_encoded_size(content, record, err, errlen);
    if (size == UINT64_MAX || !read_record(record, h, err, errlen)) return NULL;
    enc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "wogbin: out of memory"); return NULL; }
    e->content = content;
    e->layer = h[8];
    e->tail = h[9];
    memcpy(e->tailb, h + HEAD, e->tail);
    e->n = content->size;
    e->size = size;
    vg_aes_init(&e->a, KEY, 24);
    uint64_t units = e->layer == L_AES ? size / 16 : size;
    e->nck = units / CKPT + 1;
    e->ck = malloc((size_t)e->nck * (e->layer == L_AES ? 16 : 1));
    if (!e->ck) { seterr(err, errlen, "wogbin: out of memory"); free(e); return NULL; }
    if (e->layer == L_XOR) e->prev[0] = xor_salt0(size);
    return e;
}

/* plaintext block b (AES: the content's bytes, then the tail) */
static int plain_block(enc *e, uint64_t b, unsigned char p[16])
{
    uint64_t at = b * 16;
    size_t have = at >= e->n ? 0 : (size_t)(e->n - at < 16 ? e->n - at : 16);
    if (have && e->content->read(e->content->ctx, at, p, have) != VG_OK) return 0;
    memcpy(p + have, e->tailb, 16 - have);   /* (only the last block is short: 16 - have is the tail's length) */
    return 1;
}

/* move the chain back to the nearest known checkpoint at or below unit u */
static void rewind_to(enc *e, uint64_t u)
{
    uint64_t k = u / CKPT;
    if (k > e->have) k = e->have;
    if (k * CKPT <= e->next && u >= e->next) return;                 /* (already at or before it, going forward) */
    e->next = k * CKPT;
    if (e->layer == L_AES) {
        if (k) memcpy(e->prev, e->ck + 16 * (k - 1), 16);
        else memset(e->prev, 0, 16);
    } else
        e->prev[0] = k ? e->ck[k - 1] : xor_salt0(e->size);
}

static void note_ckpt(enc *e)
{
    if (e->next % CKPT || e->next / CKPT != e->have + 1 || e->have >= e->nck) return;
    if (e->layer == L_AES) memcpy(e->ck + 16 * e->have, e->prev, 16);
    else e->ck[e->have] = e->prev[0];
    ++e->have;
}

static int wb_encode(void *hd, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    enc *e = hd;
    if (at > e->size || n > e->size - at) { seterr(err, errlen, "wogbin: a read past the end"); return VG_ERR; }
    unsigned char *o = buf;
    uint64_t end = at + n;
    if (e->layer == L_AES) {
        for (uint64_t b = at / 16; b * 16 < end; ++b) {
            if (b != e->next) rewind_to(e, b);
            while (e->next <= b) {
                unsigned char p[16];
                if (!plain_block(e, e->next, p)) { seterr(err, errlen, "wogbin: the content does not read"); return VG_ERR; }
                for (int j = 0; j < 16; ++j) p[j] ^= e->prev[j];
                vg_aes_encrypt(&e->a, p, e->prev);
                ++e->next;
                note_ckpt(e);
            }
            uint64_t s = b * 16 < at ? at - b * 16 : 0, t = (b + 1) * 16 > end ? end - b * 16 : 16;
            memcpy(o, e->prev + s, (size_t)(t - s));
            o += t - s;
        }
        return VG_OK;
    }
    if (at != e->next) rewind_to(e, at);
    unsigned char tmp[4096];
    while (e->next < end) {
        size_t k = end - e->next < sizeof tmp ? (size_t)(end - e->next) : sizeof tmp;
        if (e->next / CKPT != (e->next + k - 1) / CKPT) k = (size_t)(CKPT - e->next % CKPT);  /* (stop on checkpoints) */
        if (e->content->read(e->content->ctx, e->next, tmp, k) != VG_OK) { seterr(err, errlen, "wogbin: the content does not read"); return VG_ERR; }
        unsigned char s = e->prev[0];
        for (size_t i = 0; i < k; ++i) {
            unsigned char c = tmp[i] ^ s;
            s = rotl8(s) ^ c;
            if (e->next + i >= at) *o++ = c;
        }
        e->prev[0] = s;
        e->next += k;
        note_ckpt(e);
    }
    return VG_OK;
}

static void wb_encoder_close(void *hd)
{
    enc *e = hd;
    if (!e) return;
    free(e->ck);
    free(e);
}

const vg_plugin vg_plugin_wogbin = {
    VG_PLUGIN_ABI,
    "WOGBIN",
    1,
    "World of Goo's encrypted XML files (*.bin, 2008-2013 builds): AES-192-CBC on Windows and Linux, a rolling XOR on Mac, with the keys the game ships",
    wb_recognise,
    wb_list,
    wb_decode,
    wb_encoded_size,
    wb_encoder_open,
    wb_encode,
    wb_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
