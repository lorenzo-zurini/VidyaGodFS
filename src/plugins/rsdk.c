/* rsdk.c - the RSDK3 format plugin, version 1 (vgplugin.h): the Retro Engine v3's data file (Data.rsdk of Sonic CD,
 * 2011: Christian Whitehead's engine), its files kept obfuscated by a fixed key schedule the engine itself ships. Over
 * the shared engine xseg.h: each file is one piece whose decoded bytes are the file as the engine reads it. It reads no
 * side inputs.
 *
 * THE FORMAT (little-endian), as read from Sonic CD's Data.rsdk and checked on every one of its 929 files:
 *   a 32-bit HEADER SIZE, a 16-bit FOLDER COUNT, then per folder its name's length (a byte), its name (each byte XOR
 *   (0xFF - length)) and where its files begin (32-bit, from the header's end); the header ends exactly there.
 *   Then the FILES back to back, folder after folder: a name's length (a byte), the name (each byte XOR 0xFF), the
 *   file's size (32-bit) and its bytes, obfuscated. The last file ends at the data file's end.
 * THE OBFUSCATION of a file of `size` bytes: two fixed key strings, A = "4RaS9D7KaEbxcp2o5r6t" (20 bytes) and
 * B = "3tRaUxLmEaSn" (12 bytes), a counter K = (size & 0x1FC) >> 2, positions b = K % 9 + 1 and a = K % b + 1, and a
 * nibble-swap flag s = 0. Each byte: d = byte ^ B[b] ^ K, its nibbles swapped when s, then d ^= A[a]; then a and b go
 * up by one. While a <= 19 or b <= 11: a past 19 goes back to 1 and flips s, b past 11 goes back to 1 and flips s.
 * When both are past their ends at once: K = (K + 1) & 0x7F, and if s was set: s = 0, a = K % 12 + 6, b = K % 5 + 4;
 * else s = 1, a = K % 15 + 3, b = K % 7 + 1. (Found from the bytes: the WAV, Ogg, GIF and UTF-16 text files all read
 * whole with it.) Obfuscating is the same steps backwards per byte, so every file is made again exactly; nothing of it
 * is kept in the record.
 *
 * MEMBERS: every file, named by its folder's name and its own ("Data/Game/GameConfig.bin"), its bytes deobfuscated.
 * RECORD LAYOUT RSDK3/1 = xseg.h's XSEG/1 with magic "VGRSDK31": the gaps are the header and each file's name and size
 * (as they are, obfuscated names included); no piece has parameters.
 *
 * Recognised: a header whose folders end exactly at its stated size, the first folder's files starting at 0, and the
 * files walking to the data file's end exactly, each folder's start on a file's start.
 */
#include "xseg.h"
#include "arcnames.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char MAGIC[8] = { 'V', 'G', 'R', 'S', 'D', 'K', '3', '1' };
#define WHO "rsdk3"
#define RSDK_HEAD_MAX (16u << 20)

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
static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* ---- the key schedule ---------------------------------------------------------------------------------------------- */

static const unsigned char KA[21] = "4RaS9D7KaEbxcp2o5r6t";
static const unsigned char KB[13] = "3tRaUxLmEaSn";

typedef struct ks { unsigned a, b, s, k; } ks;
static void ks_init(ks *t, uint64_t size)
{
    t->k = (unsigned)((size & 0x1FC) >> 2);
    t->b = t->k % 9 + 1;
    t->a = t->k % t->b + 1;
    t->s = 0;
}
static void ks_next(ks *t)
{
    ++t->a;
    ++t->b;
    if (t->a <= 19 || t->b <= 11) {
        if (t->a > 19) { t->a = 1; t->s ^= 1; }
        if (t->b > 11) { t->b = 1; t->s ^= 1; }
    } else {
        t->k = (t->k + 1) & 0x7F;
        if (t->s) { t->s = 0; t->a = t->k % 12 + 6; t->b = t->k % 5 + 4; }
        else { t->s = 1; t->a = t->k % 15 + 3; t->b = t->k % 7 + 1; }
    }
}
static unsigned swap4(unsigned d) { return ((d & 15) << 4) | (d >> 4); }

/* (exposed for the tests) */
void rsdk3_deobfuscate(const unsigned char *src, uint64_t n, unsigned char *dst)
{
    ks t;
    ks_init(&t, n);
    for (uint64_t i = 0; i < n; ++i) {
        unsigned d = src[i] ^ KB[t.b] ^ t.k;
        if (t.s) d = swap4(d);
        dst[i] = (unsigned char)(d ^ KA[t.a]);
        ks_next(&t);
    }
}
void rsdk3_obfuscate(const unsigned char *src, uint64_t n, unsigned char *dst)
{
    ks t;
    ks_init(&t, n);
    for (uint64_t i = 0; i < n; ++i) {
        unsigned d = src[i] ^ KA[t.a];
        if (t.s) d = swap4(d);
        dst[i] = (unsigned char)(d ^ KB[t.b] ^ t.k);
        ks_next(&t);
    }
}

static int c_decode(void *ctx, const unsigned char *src, uint64_t n, unsigned char *dec, uint64_t dn, unsigned char **par, size_t *pn)
{
    (void)ctx;
    *par = NULL;
    *pn = 0;
    if (dn != n) return VG_ERR;
    rsdk3_deobfuscate(src, n, dec);
    return VG_OK;
}
static int c_make(void *ctx, const unsigned char *dec, uint64_t dn, const unsigned char *par, size_t pn, unsigned char *out, uint64_t n)
{
    (void)ctx;
    (void)par;
    if (dn != n || pn) return VG_ERR;
    rsdk3_obfuscate(dec, n, out);
    return VG_OK;
}
static const xs_codec CODECS[2] = { { NULL, NULL }, { c_decode, c_make } };

/* ---- the directory ------------------------------------------------------------------------------------------------- */

typedef struct folder { char name[256]; size_t n; uint64_t at; } folder;

/* P NULL: only check (recognise) */
static int parse(const vg_reader *c, xs_parse *P, char *err, size_t errlen)
{
    if (P) memset(P, 0, sizeof *P);
    unsigned char h[6];
    if (c->size < 6 || rd(c, 0, h, 6) != VG_OK) { seterr(err, errlen, WHO ": not a Retro Engine v3 data file"); return VG_ERR; }
    const uint32_t hs = le32(h), nf = (uint32_t)h[4] | (uint32_t)h[5] << 8;
    if (hs < 6 || hs > c->size || hs > RSDK_HEAD_MAX || nf == 0 || (uint64_t)nf * 5 > hs - 6) {
        seterr(err, errlen, WHO ": not a Retro Engine v3 data file (its header)");
        return VG_ERR;
    }
    unsigned char *H = malloc(hs);
    folder *F = calloc(nf, sizeof *F);
    int rc = VG_ERR;
    if (!H || !F) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    if (rd(c, 0, H, hs) != VG_OK) { seterr(err, errlen, WHO ": the header does not read"); goto done; }
    size_t p = 6;
    for (uint32_t i = 0; i < nf; ++i) {
        if (p >= hs) goto badhead;
        const unsigned l = H[p++];
        if (!l || hs - p < (size_t)l + 4) goto badhead;
        for (unsigned j = 0; j < l; ++j) {
            const unsigned char ch = (unsigned char)(H[p + j] ^ (0xFF - l));
            if (ch < 0x20 || ch == 0x7F) goto badhead;
            F[i].name[j] = (char)ch;
        }
        F[i].n = l;
        F[i].at = (uint64_t)hs + le32(H + p + l);
        p += (size_t)l + 4;
        if (i == 0 ? F[i].at != hs : F[i].at < F[i - 1].at) goto badhead;
    }
    if (p != hs) goto badhead;
    uint64_t at = hs;
    uint32_t fi = 0;
    char name[512 + 1];
    while (at < c->size) {
        while (fi + 1 < nf && F[fi + 1].at <= at) {
            if (F[fi + 1].at != at) { seterr(err, errlen, WHO ": a folder starts inside a file"); goto done; }
            ++fi;
        }
        unsigned char e[1 + 255 + 4];
        if (rd(c, at, e, 1) != VG_OK || !e[0] || c->size - at < 5u + e[0] || rd(c, at + 1, e + 1, e[0] + 4u) != VG_OK) {
            seterr(err, errlen, WHO ": a file's entry runs past the end");
            goto done;
        }
        const unsigned l = e[0];
        const uint64_t sz = le32(e + 1 + l), dat = at + 5 + l;
        if (sz > c->size - dat) { seterr(err, errlen, WHO ": a file runs past the end"); goto done; }
        memcpy(name, F[fi].name, F[fi].n);
        for (unsigned j = 0; j < l; ++j) name[F[fi].n + j] = (char)(e[1 + j] ^ 0xFF);
        if (P) xs_add(P, name, F[fi].n + l, dat, sz, sz, 1);
        at = dat + sz;
    }
    for (uint32_t i = fi + 1; i < nf; ++i)   /* (folders after the last file: empty, starting at the end) */
        if (F[i].at != c->size) { seterr(err, errlen, WHO ": a folder starts past its files"); goto done; }
    if (P && P->oom) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    rc = VG_OK;
    goto done;
badhead:
    seterr(err, errlen, WHO ": its folder table does not add up");
done:
    free(H);
    free(F);
    if (rc != VG_OK && P) xs_parse_free(P);
    return rc;
}

static int rs_recognise(const vg_reader *c) { return parse(c, NULL, NULL, 0) == VG_OK; }

static int rs_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    xs_parse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = xs_list(&P, c->size, 0, WHO, fn, user, err, errlen);
    xs_parse_free(&P);
    return rc;
}
static int rs_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    xs_parse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = xs_decode(c, &P, MAGIC, WHO, CODECS, 2, NULL, content, record, NULL, err, errlen);
    xs_parse_free(&P);
    return rc;
}
static uint64_t rs_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t el) { return xs_encoded_size(MAGIC, WHO, c, r, e, el); }
static void *rs_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t el)
{
    return xs_encoder_open(MAGIC, WHO, CODECS, 2, NULL, NULL, c, r, e, el);
}

const vg_plugin vg_plugin_rsdk3 = {
    VG_PLUGIN_ABI, "RSDK3", 1,
    "Retro Engine v3 data file (Sonic CD's Data.rsdk): folders and files, each file deobfuscated by the engine's own key schedule",
    rs_recognise, rs_list, rs_decode, rs_encoded_size, rs_encoder_open, xs_encode, xs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
