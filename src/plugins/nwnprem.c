/* nwnprem.c - the NWNPREM format plugin, version 1 (vgplugin.h): Neverwinter Nights' premium modules (BioWare's store
 * modules of 2004-2006 as the GOG Diamond Edition ships them: hak/Neverwinter Nights - Kingmaker.hak, - ShadowGuard.hak,
 * - Witch's Wake.hak), an Aurora ERF encrypted with Blowfish (blowfish.h). The content is the plain ERF ("data"), which
 * the ERF plugin lists in its turn.
 *
 * THE PROTECTION (nwmain.exe 1.69, reversed from the program: its premium loader, its .dat reader and its CBlowFish).
 *   - The container: the ERF's first 8 bytes ("HAK V1.1") as they are, then every byte after them encrypted with Blowfish
 *     in ECB mode (8-byte blocks from offset 8, big-endian halves) under a 56-byte MODULE KEY.
 *   - The module key: 40 bytes from the module's .dat (premium/<module>.dat, 1024 bytes), then the MD5 of the module's
 *     .nwm (nwm/<module>.nwm, the small plain MOD the game lists: its demo script and module.ifo).
 *   - The .dat: 1024 bytes encrypted with Blowfish in ECB mode under the player's first CD key (nwncdkey.ini, "Key1=",
 *     its dashes taken out, then zero bytes to 56). Decrypted, its last byte is 40 (the key's length: the game checks it)
 *     and its first byte k says where the 40 key bytes begin (bytes k to k + 40; 199 in all three). The GOG installer
 *     writes the same CD keys and the same .dat files for every buyer, so the key is in the package's own files; the
 *     game's online authorisation is the other way it gets the same 40 bytes.
 *   - The check: the decrypted ERF's bytes 44 to 59 (its reserved area) are the MD5 of the .nwm. The game compares them
 *     and then overwrites them and bytes 8 to 15 in memory (with values it derives from the same key); the file holds the
 *     plain ERF's own header there (bytes 8 to 15 are its language count and the size of its localized strings).
 *
 * SIDE INPUTS (nsides = 3), in this order: 1. the module's .dat (premium/<module>.dat); 2. the module's .nwm
 * (nwm/<module>.nwm); 3. nwncdkey.ini. Each CD key line "Key<n>=" is tried in the file's order (the first one is the
 * game's; the others never were needed) until one decrypts the .dat to a last byte of 40 and the module key it gives makes
 * the ERF's bytes 44 to 59 the .nwm's MD5. Read only; the record copies none of them.
 *
 * CONTENT: the container decrypted (the same size: its first 8 bytes, then every block decrypted). Member "data".
 * RECORD LAYOUT NWNPREM/1 (24 bytes): "VGNWNPR1", the container's size (64-bit little-endian), the number of the CD key
 * line that unlocked it (32-bit, from 1), then 4 zero bytes. Decryption and encryption are block by block, so a read
 * starts at any block: no restart points are needed.
 *
 * Recognised: "HAK ", "ERF ", "MOD ", "NWM " or "SAV " and then "V1.0" or "V1.1" (the ERF's own signature, left in the
 * clear), a size of 8 + 8k bytes and at least 168, and a header that does NOT read as a plain ERF (its entry count and
 * its three table offsets within the file): an encrypted one. Decode refuses a container its side inputs do not unlock.
 */
#include "blowfish.h"
#include "md5.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "nwnprem"
#define DAT_N 1024u
#define KEY_N 56u
#define MODKEY_N 40u
#define NWM_MAX (64u << 20)        /* the .nwm hashed whole: a premium one is a few KiB */
#define INI_MAX (1u << 20)
#define CHUNK (1u << 20)
#define REC_N 24u
static const unsigned char MAGIC[8] = { 'V', 'G', 'N', 'W', 'N', 'P', 'R', '1' };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}
static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t le64(const unsigned char *p) { return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32; }
static void wr32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* the ERF signature (left in the clear) */
static int erf_magic(const unsigned char *h)
{
    static const char *const T[] = { "HAK ", "ERF ", "MOD ", "NWM ", "SAV " };
    int t = 0;
    for (int i = 0; i < 5; ++i) if (memcmp(h, T[i], 4) == 0) t = 1;
    return t && (memcmp(h + 4, "V1.0", 4) == 0 || memcmp(h + 4, "V1.1", 4) == 0);
}

/* a header that reads as a plain ERF: its entry count and its localized string, key and resource tables in the file */
static int plain_erf(const unsigned char *h, uint64_t size)
{
    const uint64_t n = le32(h + 16), ls = le32(h + 20), kl = le32(h + 24), rl = le32(h + 28);
    return n <= size / 8 && ls <= size && kl <= size && rl <= size;
}

static int shape_ok(const vg_reader *c, unsigned char h[160])
{
    return c->size >= 168 && (c->size - 8) % 8 == 0 && rd(c, 0, h, 160) == VG_OK && erf_magic(h);
}

static int nwnprem_recognise(const vg_reader *c)
{
    unsigned char h[160];
    return shape_ok(c, h) && !plain_erf(h, c->size);
}

/* ---- the key ------------------------------------------------------------------------------------------------------- */

/* the MD5 of a whole side input, read in pieces */
static int md5_side(const vg_reader *s, uint8_t out[16])
{
    if (s->size > NWM_MAX) return VG_ERR;
    unsigned char *b = malloc(CHUNK);
    if (!b) return VG_ERR;
    vg_md5 m;
    vg_md5_init(&m);
    for (uint64_t at = 0; at < s->size;) {
        const size_t k = s->size - at < CHUNK ? (size_t)(s->size - at) : CHUNK;
        if (rd(s, at, b, k) != VG_OK) { free(b); return VG_ERR; }
        vg_md5_update(&m, b, k);
        at += k;
    }
    vg_md5_final(&m, out);
    free(b);
    return VG_OK;
}

/* The module key from the side inputs: each CD key line of side input 3 in turn (with want > 0, only line number want)
 * whose key decrypts the .dat to a last byte of 40 gives 40 key bytes, and with the .nwm's MD5 after them a module key.
 * With a container (c not NULL) the key must also decrypt its blocks at 40 and 48 (bytes 40 to 63) to the MD5 at bytes 44
 * to 59. On VG_OK: *bf holds the key schedule, *line the line's number (from 1), md5 the .nwm's MD5. Else VG_ERR, err set. */
static int module_key(const vg_reader *c, const vg_reader *sides, uint32_t want, vg_blowfish *bf, uint32_t *line, uint8_t md5[16], char *err, size_t errlen)
{
    const vg_reader *dat = &sides[0], *nwm = &sides[1], *ini = &sides[2];
    unsigned char d[DAT_N], h[64];
    if (dat->size != DAT_N || rd(dat, 0, d, DAT_N) != VG_OK) { seterr(err, errlen, WHO ": side input 1 is not a 1024-byte premium .dat"); return VG_ERR; }
    if (md5_side(nwm, md5) != VG_OK) { seterr(err, errlen, WHO ": side input 2 (the module's .nwm) does not read"); return VG_ERR; }
    if (ini->size > INI_MAX) { seterr(err, errlen, WHO ": side input 3 (nwncdkey.ini) is over %u bytes", INI_MAX); return VG_ERR; }
    if (c && (c->size < 64 || rd(c, 0, h, 64) != VG_OK)) { seterr(err, errlen, WHO ": the container does not read"); return VG_ERR; }
    char *t = malloc((size_t)ini->size + 1);
    vg_blowfish *kb = malloc(sizeof *kb);
    if (!t || !kb || rd(ini, 0, t, (size_t)ini->size) != VG_OK) { free(t); free(kb); seterr(err, errlen, WHO ": side input 3 (nwncdkey.ini) does not read"); return VG_ERR; }
    t[ini->size] = 0;
    uint32_t n = 0;
    int found = 0;
    for (char *p = t; *p && !found;) {
        char *e = p;
        while (*e && *e != '\n' && *e != '\r') ++e;
        const char save = *e;
        *e = 0;
        if (strncmp(p, "Key", 3) == 0 && p[3] >= '0' && p[3] <= '9' && strchr(p, '=')) {
            ++n;
            if (!want || want == n) {
                unsigned char key[KEY_N] = { 0 }, x[DAT_N];
                size_t kn = 0;
                for (const char *q = strchr(p, '=') + 1; *q && kn < KEY_N; ++q)
                    if (*q != '-' && *q != ' ' && *q != '\t') key[kn++] = (unsigned char)*q;
                if (kn) {
                    vg_blowfish_init(kb, key, KEY_N);
                    memcpy(x, d, DAT_N);
                    vg_blowfish_ecb_decrypt(kb, x, DAT_N);
                    if (x[DAT_N - 1] == MODKEY_N && x[0] + MODKEY_N <= DAT_N - 1) {
                        unsigned char mk[KEY_N], b[24];
                        memcpy(mk, x + x[0], MODKEY_N);
                        memcpy(mk + MODKEY_N, md5, 16);
                        vg_blowfish_init(bf, mk, KEY_N);
                        if (c) { memcpy(b, h + 40, 24); vg_blowfish_ecb_decrypt(bf, b, 24); }
                        if (!c || memcmp(b + 4, md5, 16) == 0) { found = 1; *line = n; }
                    }
                }
            }
        }
        *e = save;
        p = e;
        while (*p == '\n' || *p == '\r') ++p;
    }
    free(t);
    free(kb);
    if (!found) { seterr(err, errlen, WHO ": the side inputs do not unlock this module (no CD key line decrypts the .dat to a key that makes the ERF's check bytes the .nwm's MD5)"); return VG_ERR; }
    return VG_OK;
}

/* ---- list, decode ------------------------------------------------------------------------------------------------- */

static int nwnprem_list_sides(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char h[160];
    if (!shape_ok(c, h) || plain_erf(h, c->size)) { seterr(err, errlen, WHO ": not an encrypted Aurora ERF (an ERF signature, 8 + 8k bytes, a header that is not plain)"); return VG_ERR; }
    vg_blowfish *bf = malloc(sizeof *bf);
    uint32_t line;
    if (!bf) { seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    uint8_t md5[16];
    if (module_key(c, sides, 0, bf, &line, md5, err, errlen) != VG_OK) { free(bf); return VG_ERR; }
    free(bf);
    vg_extent x = { 0, c->size };
    vg_member m = { "data", c->size, VG_FILE, VG_IN_CONTENT, NULL, 1, &x };
    const int r = fn(user, &m);
    return r == VG_STOP ? VG_OK : r;
}

static int nwnprem_decode_sides(const vg_reader *c, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    unsigned char h[160];
    if (!shape_ok(c, h) || plain_erf(h, c->size)) { seterr(err, errlen, WHO ": not an encrypted Aurora ERF (an ERF signature, 8 + 8k bytes, a header that is not plain)"); return VG_ERR; }
    vg_blowfish *bf = malloc(sizeof *bf);
    unsigned char *b = malloc(CHUNK), *o = malloc(CHUNK);
    uint32_t line = 0;
    int rc = VG_ERR;
    if (!bf || !b || !o) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    uint8_t md5[16];
    if (module_key(c, sides, 0, bf, &line, md5, err, errlen) != VG_OK) goto done;
    if (rd(c, 0, b, 8) != VG_OK || content->write(content->ctx, b, 8) != VG_OK) { seterr(err, errlen, WHO ": the container does not read, or the content does not write"); goto done; }
    for (uint64_t at = 8; at < c->size;) {
        const size_t k = c->size - at < CHUNK ? (size_t)(c->size - at) : CHUNK;   /* (a multiple of 8: the size is 8 + 8k) */
        if (rd(c, at, b, k) != VG_OK) { seterr(err, errlen, WHO ": the container does not read at %llu", (unsigned long long)at); goto done; }
        memcpy(o, b, k);
        vg_blowfish_ecb_decrypt(bf, o, k);
        if (content->write(content->ctx, o, k) != VG_OK) { seterr(err, errlen, WHO ": the content does not write"); goto done; }
        vg_blowfish_ecb_encrypt(bf, o, k);   /* (refused unless it encrypts back) */
        if (memcmp(o, b, k) != 0) { seterr(err, errlen, WHO ": the blocks at %llu do not encrypt back", (unsigned long long)at); goto done; }
        at += k;
    }
    unsigned char r[REC_N] = { 0 };
    memcpy(r, MAGIC, 8);
    wr64(r + 8, c->size);
    wr32(r + 16, line);
    if (record->write(record->ctx, r, REC_N) != VG_OK) { seterr(err, errlen, WHO ": the record does not write"); goto done; }
    seterr(err, errlen, WHO ": %llu bytes decrypted (CD key line %u)", (unsigned long long)c->size, line);
    rc = VG_OK;
done:
    free(bf);
    free(b);
    free(o);
    return rc;
}

/* ---- encode -------------------------------------------------------------------------------------------------------- */

typedef struct enc { const vg_reader *content; uint64_t size; vg_blowfish bf; } enc;

static int read_record(const vg_reader *content, const vg_reader *record, uint64_t *size, uint32_t *line, char *err, size_t errlen)
{
    unsigned char r[REC_N];
    if (record->size != REC_N || rd(record, 0, r, REC_N) != VG_OK || memcmp(r, MAGIC, 8) != 0 || le32(r + 20) != 0) { seterr(err, errlen, WHO ": the record does not read"); return VG_ERR; }
    *size = le64(r + 8);
    *line = le32(r + 16);
    if (*size != content->size || *size < 168 || (*size - 8) % 8 || *line == 0) { seterr(err, errlen, WHO ": the record does not fit the content"); return VG_ERR; }
    return VG_OK;
}

static uint64_t nwnprem_encoded_size_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    uint64_t size;
    uint32_t line;
    return read_record(content, record, &size, &line, err, errlen) == VG_OK ? size : UINT64_MAX;
}

static void *nwnprem_encoder_open_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    uint64_t size;
    uint32_t line;
    if (read_record(content, record, &size, &line, err, errlen) != VG_OK) return NULL;
    enc *e = malloc(sizeof *e);
    if (!e) { seterr(err, errlen, WHO ": out of memory"); return NULL; }
    e->content = content;
    e->size = size;
    /* the key of the record's CD key line; the content's check bytes (44 to 59) must be the .nwm's MD5 */
    uint8_t md5[16];
    unsigned char h[64];
    if (module_key(NULL, sides, line, &e->bf, &line, md5, err, errlen) != VG_OK) { free(e); return NULL; }
    if (rd(content, 0, h, 64) != VG_OK || memcmp(h + 44, md5, 16) != 0) {
        free(e);
        seterr(err, errlen, WHO ": the content's check bytes are not side input 2's MD5 (not this module's .nwm)");
        return NULL;
    }
    return e;
}

static int nwnprem_encode(void *v, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    enc *e = v;
    unsigned char *out = buf;
    if (at > e->size || n > e->size - at) { seterr(err, errlen, WHO ": a read past the container's end"); return VG_ERR; }
    while (n) {
        if (at < 8) {   /* the signature, in the clear */
            const size_t k = 8 - at < n ? (size_t)(8 - at) : n;
            if (rd(e->content, at, out, k) != VG_OK) { seterr(err, errlen, WHO ": the content does not read"); return VG_ERR; }
            at += k; out += k; n -= k;
            continue;
        }
        /* whole blocks from the one holding `at`, at most 4 KiB at a time */
        unsigned char b[4096];
        const uint64_t b0 = 8 + (at - 8) / 8 * 8;
        const uint64_t end = at + n;
        uint64_t b1 = 8 + (end - 8 + 7) / 8 * 8;
        if (b1 - b0 > sizeof b) b1 = b0 + sizeof b;
        if (rd(e->content, b0, b, (size_t)(b1 - b0)) != VG_OK) { seterr(err, errlen, WHO ": the content does not read"); return VG_ERR; }
        vg_blowfish_ecb_encrypt(&e->bf, b, (size_t)(b1 - b0));
        const uint64_t stop = end < b1 ? end : b1;
        memcpy(out, b + (at - b0), (size_t)(stop - at));
        out += stop - at; n -= (size_t)(stop - at); at = stop;
    }
    return VG_OK;
}

static void nwnprem_encoder_close(void *v) { free(v); }

const vg_plugin vg_plugin_nwnprem = {
    VG_PLUGIN_ABI, "NWNPREM", 1,
    "Neverwinter Nights premium module (an Aurora ERF encrypted with Blowfish; side inputs: the module's .dat, its .nwm, nwncdkey.ini), coded",
    nwnprem_recognise, NULL, NULL, NULL, NULL, nwnprem_encode, nwnprem_encoder_close,
    3, nwnprem_list_sides, nwnprem_decode_sides, nwnprem_encoded_size_sides, nwnprem_encoder_open_sides,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
