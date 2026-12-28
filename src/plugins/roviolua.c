/* roviolua.c - the ROVIOAES format plugin, version 1 (vgplugin.h): the encrypted files of Rovio's PC games (Angry Birds,
 * Angry Birds Seasons, Rio and Space: data/scripts*.lua and the other files their loader decrypts), a 7z archive
 * encrypted with AES-256 in CBC mode under a key the game's program carries (the same in every copy: one per game, kept
 * below; USER 12-14: keys a game ships pre-baked may be used). The content is the 7z archive ("data"), which the
 * SEVENZIP plugin decodes in its turn. It reads no side inputs.
 *
 * THE FORMAT. The plaintext (a 7z archive) is padded to a multiple of 16 bytes by PKCS#7 (1 to 16 bytes, each holding
 * the padding's length) and encrypted with AES-256-CBC, the initialisation vector all zero. Nothing else: no header, no
 * check. A file's key is found by decrypting its first block with each key: the right one gives 7z's signature
 * (37 7A BC AF 27 1C).
 *
 * Re-encryption is deterministic (the IV is fixed and the padding is PKCS#7's), so the container is made again from the
 * content alone. DECODE refuses a file whose padding is not PKCS#7's or that does not encrypt back to its bytes.
 *
 * RECORD: "VGRAES1\0", the key's number (32-bit little-endian, the order of KEYS), the number of checkpoints (32-bit),
 * then the checkpoints: the ciphertext block before every 4096th block (16 bytes each, for blocks 4096, 8192, …), so the
 * encoder starts at the nearest one below a read instead of the file's start. The container is
 * 16 * (content size / 16 + 1) bytes.
 *
 * Recognised: a size that is a multiple of 16, at least 32, and a first block that one of the keys decrypts to 7z's
 * signature.
 */
#include "aes.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CKPT 4096u                 /* blocks between checkpoints */
#define HEAD 16u
#define BUFB 4096u                 /* blocks read at a time */

static const char *const KEYS[] = {
    "USCaPQpA4TSNVxMI1v9SK9UC0yZuAnb2",   /* Angry Birds */
    "zePhest5faQuX2S2Apre@4reChAtEvUt",   /* Angry Birds Seasons */
    "BIKhRT4ru6v6Y4D5sx9i9tm8jdYV8fKW",   /* Angry Birds Rio */
    "RmgdZ0JenLFgWwkYvCL2lSahFbEhFec4",   /* Angry Birds Space */
};
#define NKEYS (sizeof KEYS / sizeof KEYS[0])
static const unsigned char SIG7Z[6] = { 0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c };
static const unsigned char MAGIC[8] = { 'V', 'G', 'R', 'A', 'E', 'S', '1', 0 };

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

/* the key's number, or -1: the one that decrypts the first block to 7z's signature */
static int find_key(const vg_reader *c, vg_aes *a)
{
    unsigned char b[16], p[16];
    if (c->size < 32 || c->size % 16 || c->read(c->ctx, 0, b, 16) != VG_OK) return -1;
    for (unsigned k = 0; k < NKEYS; ++k) {
        vg_aes t;
        vg_aes_init(&t, (const unsigned char *)KEYS[k], 32);
        vg_aes_decrypt(&t, b, p);
        if (memcmp(p, SIG7Z, 6) == 0) { /* (the IV is zero: the first block's plaintext is its decryption) */
            if (a) *a = t;
            return (int)k;
        }
    }
    return -1;
}

static int rv_recognise(const vg_reader *c) { return find_key(c, NULL) >= 0; }

/* the content's size: the container's less its padding (read from the last block) */
static int content_size(const vg_reader *c, const vg_aes *a, uint64_t *n)
{
    unsigned char b[32], p[16];
    if (c->read(c->ctx, c->size - 32, b, 32) != VG_OK) return 0;
    vg_aes_decrypt(a, b + 16, p);
    for (int i = 0; i < 16; ++i) p[i] ^= b[i];
    unsigned pad = p[15];
    if (pad < 1 || pad > 16) return 0;
    for (unsigned i = 16 - pad; i < 16; ++i)
        if (p[i] != pad) return 0;
    *n = c->size - pad;
    return 1;
}

static int rv_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vg_aes a;
    uint64_t n;
    if (find_key(c, &a) < 0) { seterr(err, errlen, "roviolua: no key of the games' decrypts it to a 7z archive"); return VG_ERR; }
    if (!content_size(c, &a, &n)) { seterr(err, errlen, "roviolua: its last block holds no PKCS#7 padding"); return VG_ERR; }
    vg_extent e = { 0, n };
    vg_member m = { "data", n, VG_FILE, VG_IN_CONTENT, NULL, n ? 1 : 0, &e };
    int r = fn(user, &m);
    return r == VG_STOP ? VG_OK : r;
}

static int rv_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vg_aes a;
    uint64_t n;
    int key = find_key(c, &a);
    if (key < 0) { seterr(err, errlen, "roviolua: no key of the games' decrypts it to a 7z archive"); return VG_ERR; }
    if (!content_size(c, &a, &n)) { seterr(err, errlen, "roviolua: its last block holds no PKCS#7 padding"); return VG_ERR; }
    uint64_t blocks = c->size / 16, nck = (blocks - 1) / CKPT;
    if (nck > UINT32_MAX) { seterr(err, errlen, "roviolua: too big"); return VG_ERR; }
    unsigned char *buf = malloc((size_t)BUFB * 16), *out = malloc((size_t)BUFB * 16), *ck = malloc(nck ? (size_t)nck * 16 : 1);
    int rc = VG_ERR;
    if (!buf || !out || !ck) { seterr(err, errlen, "roviolua: out of memory"); goto done; }
    unsigned char prev[16] = { 0 }, eprev[16] = { 0 };
    uint64_t written = 0;
    for (uint64_t b = 0; b < blocks;) {
        uint64_t k = blocks - b < BUFB ? blocks - b : BUFB;
        if (c->read(c->ctx, b * 16, buf, (size_t)k * 16) != VG_OK) { seterr(err, errlen, "roviolua: the file does not read"); goto done; }
        for (uint64_t i = 0; i < k; ++i) {
            const unsigned char *cb = buf + 16 * i;
            unsigned char *p = out + 16 * i, x[16];
            if ((b + i) && (b + i) % CKPT == 0) memcpy(ck + 16 * ((b + i) / CKPT - 1), prev, 16);
            vg_aes_decrypt(&a, cb, p);
            for (int j = 0; j < 16; ++j) p[j] ^= prev[j];
            /* (the check: encrypted again from what this plugin's encoder will have, the same bytes) */
            for (int j = 0; j < 16; ++j) x[j] = p[j] ^ eprev[j];
            vg_aes_encrypt(&a, x, eprev);
            if (memcmp(eprev, cb, 16) != 0) { seterr(err, errlen, "roviolua: block %llu does not encrypt back", (unsigned long long)(b + i)); goto done; }
            memcpy(prev, cb, 16);
        }
        uint64_t take = k * 16;
        if (written + take > n) take = n - written;
        if (take && content->write(content->ctx, out, (size_t)take) != VG_OK) { seterr(err, errlen, "roviolua: out of room"); goto done; }
        written += take;
        b += k;
    }
    unsigned char h[HEAD];
    memcpy(h, MAGIC, 8);
    wr32(h + 8, (uint32_t)key);
    wr32(h + 12, (uint32_t)nck);
    if (record->write(record->ctx, h, HEAD) != VG_OK || (nck && record->write(record->ctx, ck, (size_t)nck * 16) != VG_OK)) {
        seterr(err, errlen, "roviolua: out of room");
        goto done;
    }
    rc = VG_OK;
done:
    free(buf);
    free(out);
    free(ck);
    return rc;
}

typedef struct enc {
    const vg_reader *content;
    vg_aes a;
    uint64_t n, size, nck;
    unsigned char *ck;
    uint64_t next;            /* the next block the chain is at */
    unsigned char prev[16];   /* the ciphertext block before it */
} enc;

static int read_record(const vg_reader *record, unsigned char h[HEAD], char *err, size_t errlen)
{
    if (record->size < HEAD || record->read(record->ctx, 0, h, HEAD) != VG_OK || memcmp(h, MAGIC, 8) != 0) { seterr(err, errlen, "roviolua: not its record"); return 0; }
    if (rd32(h + 8) >= NKEYS || record->size != HEAD + 16ull * rd32(h + 12)) { seterr(err, errlen, "roviolua: a damaged record"); return 0; }
    return 1;
}

static uint64_t rv_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char h[HEAD];
    if (!read_record(record, h, err, errlen)) return UINT64_MAX;
    uint64_t size = (content->size / 16 + 1) * 16;
    if ((size / 16 - 1) / CKPT != rd32(h + 12)) { seterr(err, errlen, "roviolua: the record's checkpoints are not the content's"); return UINT64_MAX; }
    return size;
}

static void *rv_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char h[HEAD];
    if (rv_encoded_size(content, record, err, errlen) == UINT64_MAX || !read_record(record, h, err, errlen)) return NULL;
    enc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "roviolua: out of memory"); return NULL; }
    e->content = content;
    e->n = content->size;
    e->size = (e->n / 16 + 1) * 16;
    e->nck = rd32(h + 12);
    vg_aes_init(&e->a, (const unsigned char *)KEYS[rd32(h + 8)], 32);
    e->ck = malloc(e->nck ? (size_t)e->nck * 16 : 1);
    if (!e->ck || (e->nck && record->read(record->ctx, HEAD, e->ck, (size_t)e->nck * 16) != VG_OK)) {
        seterr(err, errlen, "roviolua: the record does not read");
        free(e->ck);
        free(e);
        return NULL;
    }
    return e;
}

/* plaintext block b (the content's bytes, then the padding) */
static int plain_block(enc *e, uint64_t b, unsigned char p[16])
{
    uint64_t at = b * 16;
    size_t have = at >= e->n ? 0 : (size_t)(e->n - at < 16 ? e->n - at : 16);
    if (have && e->content->read(e->content->ctx, at, p, have) != VG_OK) return 0;
    unsigned pad = (unsigned)(e->size - e->n);
    for (size_t i = have; i < 16; ++i) p[i] = (unsigned char)pad;
    return 1;
}

static int rv_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    enc *e = h;
    if (at > e->size || n > e->size - at) { seterr(err, errlen, "roviolua: a read past the end"); return VG_ERR; }
    unsigned char *o = buf;
    uint64_t end = at + n;
    for (uint64_t b = at / 16; b * 16 < end; ++b) {
        if (b != e->next) {                                   /* (start again at the checkpoint below) */
            uint64_t k = b / CKPT;
            if (b < e->next || k * CKPT > e->next) {
                e->next = k * CKPT;
                if (k) memcpy(e->prev, e->ck + 16 * (k - 1), 16);
                else memset(e->prev, 0, 16);
            }
            while (e->next < b) {
                unsigned char p[16];
                if (!plain_block(e, e->next, p)) { seterr(err, errlen, "roviolua: the content does not read"); return VG_ERR; }
                for (int j = 0; j < 16; ++j) p[j] ^= e->prev[j];
                vg_aes_encrypt(&e->a, p, e->prev);
                ++e->next;
            }
        }
        unsigned char p[16];
        if (!plain_block(e, b, p)) { seterr(err, errlen, "roviolua: the content does not read"); return VG_ERR; }
        for (int j = 0; j < 16; ++j) p[j] ^= e->prev[j];
        vg_aes_encrypt(&e->a, p, e->prev);
        e->next = b + 1;
        uint64_t s = b * 16 < at ? at - b * 16 : 0, t = (b + 1) * 16 > end ? end - b * 16 : 16;
        memcpy(o, e->prev + s, (size_t)(t - s));
        o += t - s;
    }
    return VG_OK;
}

static void rv_encoder_close(void *h)
{
    enc *e = h;
    if (!e) return;
    free(e->ck);
    free(e);
}

const vg_plugin vg_plugin_roviolua = {
    VG_PLUGIN_ABI,
    "ROVIOAES",
    1,
    "Rovio's AES-256-CBC encrypted files (Angry Birds, Seasons, Rio, Space: the scripts' 7z archives), decrypted with the key each game ships",
    rv_recognise,
    rv_list,
    rv_decode,
    rv_encoded_size,
    rv_encoder_open,
    rv_encode,
    rv_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
