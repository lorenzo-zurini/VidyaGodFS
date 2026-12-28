/* rsdk.c - the RSDK3 and RSDK4 format plugins, version 1 each (vgplugin.h). RSDK4 is described after RSDK3's code, below.
 *
 * RSDK3: the Retro Engine v3's data file (Data.rsdk of Sonic CD,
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
#include "recwin.h"
#include "md5.h"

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

/* (arc-recmem, 12-23) parse(c, NULL)'s answer without the header read whole or a folder table of names: it held the
 * header (up to 16 MiB, as its first word says) and 272 bytes for each folder before reading one. The header is walked
 * through a window (recwin.h), each folder's place kept (8 bytes a folder), then the files walked as parse walks them. */
static int rs_recognise(const vg_reader *c)
{
    unsigned char h[6];
    if (c->size < 6 || rd(c, 0, h, 6) != VG_OK) return 0;
    const uint32_t hs = le32(h), nf = (uint32_t)h[4] | (uint32_t)h[5] << 8;
    if (hs < 6 || hs > c->size || hs > RSDK_HEAD_MAX || nf == 0 || (uint64_t)nf * 5 > hs - 6) return 0;
    recwin w;
    uint64_t *fat = malloc((size_t)nf * sizeof *fat);
    int ok = 0;
    if (!fat || recwin_open(&w, c, RECWIN_DEFAULT)) { free(fat); return 0; }
    uint64_t p = 6;
    for (uint32_t i = 0; i < nf; ++i) {
        const unsigned char *x;
        if (p >= hs || !(x = recwin_at(&w, p, 1))) goto done;
        const unsigned l = x[0];
        ++p;
        if (!l || hs - p < (uint64_t)l + 4 || !(x = recwin_at(&w, p, l + 4u))) goto done;
        for (unsigned j = 0; j < l; ++j) {
            const unsigned char ch = (unsigned char)(x[j] ^ (0xFF - l));
            if (ch < 0x20 || ch == 0x7F) goto done;
        }
        fat[i] = (uint64_t)hs + le32(x + l);
        p += (uint64_t)l + 4;
        if (i == 0 ? fat[i] != hs : fat[i] < fat[i - 1]) goto done;
    }
    if (p != hs) goto done;
    uint64_t at = hs;
    uint32_t fi = 0;
    while (at < c->size) {
        while (fi + 1 < nf && fat[fi + 1] <= at) {
            if (fat[fi + 1] != at) goto done;
            ++fi;
        }
        unsigned char e[1 + 255 + 4];
        if (rd(c, at, e, 1) != VG_OK || !e[0] || c->size - at < 5u + e[0] || rd(c, at + 1, e + 1, e[0] + 4u) != VG_OK) goto done;
        const unsigned l = e[0];
        const uint64_t sz = le32(e + 1 + l), dat = at + 5 + l;
        if (sz > c->size - dat) goto done;
        at = dat + sz;
    }
    for (uint32_t i = fi + 1; i < nf; ++i) if (fat[i] != c->size) goto done;
    ok = 1;
done:
    recwin_close(&w);
    free(fat);
    return ok;
}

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

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t rsdk3_record_kept(const vg_reader *record);
static uint64_t rsdk4_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_rsdk3 = {
    VG_PLUGIN_ABI, "RSDK3", 1,
    "Retro Engine v3 data file (Sonic CD's Data.rsdk): folders and files, each file deobfuscated by the engine's own key schedule",
    rs_recognise, rs_list, rs_decode, rs_encoded_size, rs_encoder_open, xs_encode, xs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = rsdk3_record_kept
};

/* ==== RSDK4 ==========================================================================================================
 * The Retro Engine v4's data file ("RSDKvB": Sonic the Hedgehog's Data.rsdk of 2013, and the engine's later v4 games),
 * its files encrypted by keys the engine derives from each file's size. Over xseg.h like RSDK3. No side inputs.
 *
 * THE FORMAT (little-endian), as read from Sonic 1's data.rsdk and checked on all of its 327 files:
 *   "RSDKvB", a 16-bit FILE COUNT, then per file 24 bytes: the MD5 of its lowercased path ("data/game/gameconfig.bin")
 *   as four 32-bit words each stored with its bytes reversed, its offset (32-bit, from the data file's start) and its
 *   size (32-bit; the top bit set when the file is encrypted). The files follow the table.
 * THE ENCRYPTION of a file of `size` bytes: two 16-byte keys, A = the MD5 of the decimal text of size and B = the MD5 of
 *   the decimal text of size / 2 + 1, each as four words with their bytes reversed (as the table's hashes); a counter
 *   N = (size / 4) & 0x7F, positions a = 0, b = 8 and a nibble-swap flag s = 0. Each byte: d = byte ^ N ^ B[b], its
 *   nibbles swapped when s, then d ^= A[a]; a and b go up by one; then while a <= 15: b past 12 goes back to 0 and flips
 *   s; else while b <= 8: a goes back to 0 and flips s; else N = (N + 2) & 0x7F and, if s was set, s = 0, a = N % 7,
 *   b = N % 12 + 2, else s = 1, b = N % 7, a = N % 12 + 3. (Found from the bytes: every encrypted PNG in Sonic 1's data
 *   file reads whole with its chunks' CRCs right; the GIF, WAV and text files read too.) Encrypting runs the same steps
 *   backwards per byte, so every file is made again exactly; nothing of it is kept in the record.
 *
 * NAMES. The data file holds only each path's MD5, so the names are found again: every string of two or more printable
 *   characters (and every UTF-16 one) in the decoded files of at most 1 MiB that are not media (Ogg, WAV, PNG, GIF) is
 *   tried under the engine's own folders ("Data/Sprites/", "Data/Music/", "Data/Stages/<it>/Act1.bin", …, ENGINE_DIRS
 *   below) with the engine's extensions, and a path whose MD5 is a file's names that file. A file no string names is
 *   "unnamed/<its path's MD5 in hex>.<ogg, wav, png, gif or bin by its first bytes>". The names come from the data file
 *   alone, the same every time; Sonic 1's: 178 of its 327 files named.
 * MEMBERS: every file in offset order, decrypted.
 * RECORD LAYOUT RSDK4/1 = xseg.h's XSEG/1 with magic "VGRSDK41": the gaps are the head and its table (and anything
 *   between files); a piece is kind 0 (a plain file) or 1 (an encrypted one) and has no parameters.
 *
 * Recognised: "RSDKvB", a table inside the file, and files that lie after the table, inside the file and apart.
 */

static const char MAGIC4[8] = { 'V', 'G', 'R', 'S', 'D', 'K', '4', '1' };
#define WHO4 "rsdk4"

typedef struct ks4 { unsigned char A[16], B[16]; unsigned n, a, b, s; } ks4;

static void md5_words(const char *txt, unsigned char out[16])
{
    unsigned char d[16];
    vg_md5_of(txt, strlen(txt), d);
    for (int i = 0; i < 16; i += 4) { out[i] = d[i + 3]; out[i + 1] = d[i + 2]; out[i + 2] = d[i + 1]; out[i + 3] = d[i]; }
}
static void ks4_init(ks4 *t, uint64_t size)
{
    char txt[32];
    snprintf(txt, sizeof txt, "%u", (unsigned)size);
    md5_words(txt, t->A);
    snprintf(txt, sizeof txt, "%u", (unsigned)((size >> 1) + 1));
    md5_words(txt, t->B);
    t->n = (unsigned)((size / 4) & 0x7F);
    t->a = 0;
    t->b = 8;
    t->s = 0;
}
static void ks4_next(ks4 *t)
{
    ++t->a;
    ++t->b;
    if (t->a <= 15) {
        if (t->b > 12) { t->b = 0; t->s ^= 1; }
    } else if (t->b <= 8) {
        t->a = 0;
        t->s ^= 1;
    } else {
        t->n = (t->n + 2) & 0x7F;
        if (t->s) { t->s = 0; t->a = t->n % 7; t->b = t->n % 12 + 2; }
        else { t->s = 1; t->b = t->n % 7; t->a = t->n % 12 + 3; }
    }
}
/* the first m bytes of a file of n bytes */
static void decrypt4(const unsigned char *src, uint64_t n, uint64_t m, unsigned char *dst)
{
    ks4 t;
    ks4_init(&t, n);
    for (uint64_t i = 0; i < m; ++i) {
        unsigned d = src[i] ^ t.n ^ t.B[t.b];
        if (t.s) d = swap4(d);
        dst[i] = (unsigned char)(d ^ t.A[t.a]);
        ks4_next(&t);
    }
}
/* (exposed for the tests) */
void rsdk4_decrypt(const unsigned char *src, uint64_t n, unsigned char *dst) { decrypt4(src, n, n, dst); }
void rsdk4_encrypt(const unsigned char *src, uint64_t n, unsigned char *dst)
{
    ks4 t;
    ks4_init(&t, n);
    for (uint64_t i = 0; i < n; ++i) {
        unsigned d = src[i] ^ t.A[t.a];
        if (t.s) d = swap4(d);
        dst[i] = (unsigned char)(d ^ t.n ^ t.B[t.b]);
        ks4_next(&t);
    }
}
static int c4_decode(void *ctx, const unsigned char *src, uint64_t n, unsigned char *dec, uint64_t dn, unsigned char **par, size_t *pn)
{
    (void)ctx;
    *par = NULL;
    *pn = 0;
    if (dn != n || n > 0x7FFFFFFFu) return VG_ERR;
    rsdk4_decrypt(src, n, dec);
    return VG_OK;
}
static int c4_make(void *ctx, const unsigned char *dec, uint64_t dn, const unsigned char *par, size_t pn, unsigned char *out, uint64_t n)
{
    (void)ctx;
    (void)par;
    if (dn != n || pn || n > 0x7FFFFFFFu) return VG_ERR;
    rsdk4_encrypt(dec, n, out);
    return VG_OK;
}
static const xs_codec CODECS4[2] = { { NULL, NULL }, { c4_decode, c4_make } };

typedef struct ent4 { unsigned char h[16]; uint32_t at, n; int enc; uint32_t name_at; uint16_t name_n; } ent4;

static int ent4_cmp(const void *x, const void *y)
{
    const ent4 *a = x, *b = y;
    return a->at < b->at ? -1 : a->at > b->at;
}

/* the table, sorted by offset; *out malloc'd */
static int parse4(const vg_reader *c, ent4 **out, uint32_t *nout, char *err, size_t errlen)
{
    *out = NULL;
    *nout = 0;
    unsigned char h[8];
    if (c->size < 8 || rd(c, 0, h, 8) != VG_OK || memcmp(h, "RSDKvB", 6) != 0) {
        seterr(err, errlen, WHO4 ": not a Retro Engine v4 data file");
        return VG_ERR;
    }
    const uint32_t nf = (uint32_t)h[6] | (uint32_t)h[7] << 8;
    const uint64_t head = 8 + 24ull * nf;
    if (head > c->size) { seterr(err, errlen, WHO4 ": its table runs past the end"); return VG_ERR; }
    ent4 *E = calloc(nf ? nf : 1, sizeof *E);
    unsigned char *T = malloc(24ull * nf + 1);
    if (!E || !T) { free(E); free(T); seterr(err, errlen, WHO4 ": out of memory"); return VG_ERR; }
    if (nf && rd(c, 8, T, 24ull * nf) != VG_OK) { free(E); free(T); seterr(err, errlen, WHO4 ": its table does not read"); return VG_ERR; }
    for (uint32_t i = 0; i < nf; ++i) {
        const unsigned char *t = T + 24ull * i;
        for (int k = 0; k < 16; k += 4) { E[i].h[k] = t[k + 3]; E[i].h[k + 1] = t[k + 2]; E[i].h[k + 2] = t[k + 1]; E[i].h[k + 3] = t[k]; }
        E[i].at = le32(t + 16);
        const uint32_t sz = le32(t + 20);
        E[i].enc = (int)(sz >> 31);
        E[i].n = sz & 0x7FFFFFFFu;
    }
    free(T);
    qsort(E, nf, sizeof *E, ent4_cmp);
    uint64_t end = head;
    for (uint32_t i = 0; i < nf; ++i) {
        if (E[i].at < end || E[i].n > c->size - E[i].at) {
            seterr(err, errlen, WHO4 ": a file lies %s", E[i].at < end ? "over the table or another file" : "past the end");
            free(E);
            return VG_ERR;
        }
        end = (uint64_t)E[i].at + E[i].n;
    }
    *out = E;
    *nout = nf;
    return VG_OK;
}

/* ---- finding the names again ---- */

static const char *const ENGINE_DIRS[] = { "", "Data/", "Data/Game/", "Data/Game/Menu/", "Data/Scripts/", "Data/Scripts/ByteCode/",
                                           "Data/SoundFX/", "Data/Sprites/", "Data/Sprites/Global/", "Data/Sprites/Menu/",
                                           "Data/Stages/", "Data/Music/", "Data/Animations/", "Data/Palettes/", "Data/Video/",
                                           "Data/Fonts/" };
static const char *const ENGINE_EXTS[] = { "", ".ani", ".gif", ".ogg", ".bin", ".txt", ".wav", ".png", ".act", ".fnt", ".xml" };
static const char *const STAGE_FILES[] = { "Act1.bin", "Act2.bin", "Act3.bin", "Act4.bin", "Act5.bin", "Act6.bin", "Act7.bin",
                                           "Act8.bin", "Act9.bin", "StageConfig.bin", "16x16Tiles.gif", "128x128Tiles.bin",
                                           "CollisionMasks.bin", "Backgrounds.bin" };
#define NM_TOKEN_MAX 200u
#define NM_FILE_MAX (1u << 20)

typedef struct namer {
    ent4 *E;
    uint32_t n;
    uint32_t *slot;      /* open addressing over the entries' hashes: index + 1, 0 empty */
    size_t nslot;
    uint64_t *seen;      /* tokens already tried (their FNV-1a), open addressing, 0 empty */
    size_t nseen, used;
    char *names;
    size_t names_n, names_cap;
    int oom;
} namer;

static uint64_t fnv(const void *p, size_t n)
{
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < n; ++i) h = (h ^ ((const unsigned char *)p)[i]) * 1099511628211ull;
    return h ? h : 1;
}
static void nm_put(namer *N, ent4 *e, const char *path, size_t len)
{
    if (N->names_n + len > N->names_cap) {
        size_t cap = N->names_cap ? N->names_cap * 2 : 4096;
        while (cap < N->names_n + len) cap *= 2;
        char *q = realloc(N->names, cap);
        if (!q) { N->oom = 1; return; }
        N->names = q;
        N->names_cap = cap;
    }
    memcpy(N->names + N->names_n, path, len);
    e->name_at = (uint32_t)N->names_n;
    e->name_n = (uint16_t)len;
    N->names_n += len;
}
static void nm_try(namer *N, const char *path, size_t len)
{
    char low[512];
    if (len >= sizeof low) return;
    for (size_t i = 0; i < len; ++i) low[i] = (char)(path[i] >= 'A' && path[i] <= 'Z' ? path[i] + 32 : path[i]);
    unsigned char d[16];
    vg_md5_of(low, len, d);
    uint64_t k = le32(d) | (uint64_t)le32(d + 4) << 32;
    for (size_t s = (size_t)(k % N->nslot);; s = (s + 1) % N->nslot) {
        const uint32_t i = N->slot[s];
        if (!i) return;
        ent4 *e = &N->E[i - 1];
        if (memcmp(e->h, d, 16) != 0) continue;
        if (!e->name_n) nm_put(N, e, path, len);   /* (else named already, by an earlier string) */
        return;
    }
}
static void nm_token(namer *N, const char *t, size_t n)
{
    while (n && t[0] == ' ') { ++t; --n; }
    while (n && t[n - 1] == ' ') --n;
    if (n < 2 || n > NM_TOKEN_MAX) return;
    const uint64_t h = fnv(t, n);
    for (size_t s = (size_t)(h % N->nseen);; s = (s + 1) % N->nseen) {
        if (N->seen[s] == h) return;
        if (!N->seen[s]) {
            if (N->used * 2 >= N->nseen) return;   /* (full: no more strings are tried) */
            N->seen[s] = h;
            ++N->used;
            break;
        }
    }
    char p[512];
    for (size_t d = 0; d < sizeof ENGINE_DIRS / sizeof *ENGINE_DIRS; ++d)
        for (size_t x = 0; x < sizeof ENGINE_EXTS / sizeof *ENGINE_EXTS; ++x) {
            int k = snprintf(p, sizeof p, "%s%.*s%s", ENGINE_DIRS[d], (int)n, t, ENGINE_EXTS[x]);
            if (k > 0 && (size_t)k < sizeof p) nm_try(N, p, (size_t)k);
        }
    for (size_t f = 0; f < sizeof STAGE_FILES / sizeof *STAGE_FILES; ++f) {
        int k = snprintf(p, sizeof p, "Data/Stages/%.*s/%s", (int)n, t, STAGE_FILES[f]);
        if (k > 0 && (size_t)k < sizeof p) nm_try(N, p, (size_t)k);
    }
}
static int is_media(const unsigned char *d, size_t n)
{
    return n >= 4 && (memcmp(d, "OggS", 4) == 0 || memcmp(d, "RIFF", 4) == 0 || memcmp(d, "\x89PNG", 4) == 0 || memcmp(d, "GIF8", 4) == 0);
}
static void nm_strings(namer *N, const unsigned char *d, size_t n)
{
    char t[NM_TOKEN_MAX + 1];
    size_t k = 0;
    for (size_t i = 0; i <= n; ++i) {      /* ASCII runs */
        if (i < n && d[i] >= 0x20 && d[i] < 0x7F) { if (k < sizeof t) t[k] = (char)d[i]; ++k; continue; }
        if (k <= NM_TOKEN_MAX) nm_token(N, t, k);
        k = 0;
    }
    for (int odd = 0; odd < 2; ++odd) {     /* UTF-16LE runs of ASCII characters */
        k = 0;
        for (size_t i = (size_t)odd; i + 1 <= n; i += 2) {
            if (i + 1 < n && d[i] >= 0x20 && d[i] < 0x7F && d[i + 1] == 0) { if (k < sizeof t) t[k] = (char)d[i]; ++k; continue; }
            if (k >= 3 && k <= NM_TOKEN_MAX) nm_token(N, t, k);
            k = 0;
        }
    }
}
/* names every entry it can; the rest "unnamed/<hex>.<ext>" */
static int name4(const vg_reader *c, ent4 *E, uint32_t nf, char **names_out, char *err, size_t errlen)
{
    namer N;
    memset(&N, 0, sizeof N);
    N.E = E;
    N.n = nf;
    N.nslot = (size_t)nf * 2 + 1;
    N.nseen = 1u << 20;
    N.slot = calloc(N.nslot, sizeof *N.slot);
    N.seen = calloc(N.nseen, sizeof *N.seen);
    unsigned char *buf = malloc(NM_FILE_MAX), *dec = malloc(NM_FILE_MAX);
    int rc = VG_ERR;
    if (!N.slot || !N.seen || !buf || !dec) { seterr(err, errlen, WHO4 ": out of memory"); goto done; }
    for (uint32_t i = 0; i < nf; ++i) {
        E[i].name_n = 0;
        const uint64_t k = le32(E[i].h) | (uint64_t)le32(E[i].h + 4) << 32;
        size_t s = (size_t)(k % N.nslot);
        while (N.slot[s]) s = (s + 1) % N.nslot;
        N.slot[s] = i + 1;
    }
    {
        static const char gc[] = "Data/Game/GameConfig.bin", bc[] = "Data/Scripts/ByteCode/GlobalCode.bin";
        nm_try(&N, gc, sizeof gc - 1);
        nm_try(&N, bc, sizeof bc - 1);
    }
    for (uint32_t i = 0; i < nf; ++i) {
        if (!E[i].n || E[i].n > NM_FILE_MAX) continue;
        if (rd(c, E[i].at, buf, E[i].n) != VG_OK) { seterr(err, errlen, WHO4 ": a file does not read"); goto done; }
        const unsigned char *d = buf;
        if (E[i].enc) { rsdk4_decrypt(buf, E[i].n, dec); d = dec; }
        if (!is_media(d, E[i].n)) nm_strings(&N, d, E[i].n);
    }
    for (uint32_t i = 0; i < nf; ++i) {   /* the unnamed */
        if (E[i].name_n) continue;
        unsigned char m[4] = { 0 };
        const size_t mn = E[i].n < 4 ? E[i].n : 4;
        if (mn && rd(c, E[i].at, m, mn) != VG_OK) { seterr(err, errlen, WHO4 ": a file does not read"); goto done; }
        unsigned char md[4] = { 0 };
        if (E[i].enc) decrypt4(m, E[i].n, mn, md);
        else memcpy(md, m, mn);
        const char *ext = mn < 4 ? "bin" : !memcmp(md, "OggS", 4) ? "ogg" : !memcmp(md, "RIFF", 4) ? "wav" : !memcmp(md, "\x89PNG", 4) ? "png" : !memcmp(md, "GIF8", 4) ? "gif" : "bin";
        char p[64];
        int k = snprintf(p, sizeof p, "unnamed/");
        for (int j = 0; j < 16; ++j) k += snprintf(p + k, sizeof p - (size_t)k, "%02x", E[i].h[j]);
        k += snprintf(p + k, sizeof p - (size_t)k, ".%s", ext);
        nm_put(&N, &E[i], p, (size_t)k);
    }
    if (N.oom) { seterr(err, errlen, WHO4 ": out of memory"); goto done; }
    *names_out = N.names;
    N.names = NULL;
    rc = VG_OK;
done:
    free(N.slot);
    free(N.seen);
    free(N.names);
    free(buf);
    free(dec);
    return rc;
}

static int to_xs(const ent4 *E, uint32_t nf, const char *names, xs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    for (uint32_t i = 0; i < nf; ++i) {
        char hex[40];
        const char *nm = names ? names + E[i].name_at : hex;
        size_t nn = names ? E[i].name_n : 0;
        if (!names) { for (int j = 0; j < 16; ++j) snprintf(hex + 2 * j, 3, "%02x", E[i].h[j]); nn = 32; }
        xs_add(P, nm, nn, E[i].at, E[i].n, E[i].n, E[i].enc ? 1 : 0);
    }
    if (P->oom) { xs_parse_free(P); seterr(err, errlen, WHO4 ": out of memory"); return VG_ERR; }
    return VG_OK;
}

static int r4_recognise(const vg_reader *c)
{
    ent4 *E;
    uint32_t nf;
    if (parse4(c, &E, &nf, NULL, 0) != VG_OK) return 0;
    free(E);
    return 1;
}
static int r4_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    ent4 *E;
    uint32_t nf;
    if (parse4(c, &E, &nf, err, errlen) != VG_OK) return VG_ERR;
    char *names = NULL;
    xs_parse P;
    int rc = VG_ERR;
    if (name4(c, E, nf, &names, err, errlen) == VG_OK && to_xs(E, nf, names, &P, err, errlen) == VG_OK) {
        rc = xs_list(&P, c->size, 0, WHO4, fn, user, err, errlen);
        xs_parse_free(&P);
    }
    free(names);
    free(E);
    return rc;
}
static int r4_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    ent4 *E;
    uint32_t nf;
    if (parse4(c, &E, &nf, err, errlen) != VG_OK) return VG_ERR;
    xs_parse P;
    int rc = VG_ERR;
    if (to_xs(E, nf, NULL, &P, err, errlen) == VG_OK) {
        rc = xs_decode(c, &P, MAGIC4, WHO4, CODECS4, 2, NULL, content, record, NULL, err, errlen);
        xs_parse_free(&P);
    }
    free(E);
    return rc;
}
static uint64_t r4_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t el) { return xs_encoded_size(MAGIC4, WHO4, c, r, e, el); }
static void *r4_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t el)
{
    return xs_encoder_open(MAGIC4, WHO4, CODECS4, 2, NULL, NULL, c, r, e, el);
}

const vg_plugin vg_plugin_rsdk4 = {
    VG_PLUGIN_ABI, "RSDK4", 1,
    "Retro Engine v4 data file (\"RSDKvB\", Sonic 1's Data.rsdk): files by their paths' MD5, each decrypted by the engine's size-derived keys",
    r4_recognise, r4_list, r4_decode, r4_encoded_size, r4_encoder_open, xs_encode, xs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = rsdk4_record_kept
};

/* ---- record_kept (vgplugin.h): the obfuscation is made again with no parameters: exact; RAW pieces keep their bytes ---- */
static uint64_t rsdk3_record_kept(const vg_reader *record) { return xs_record_kept(MAGIC, record, 2u, NULL); }
static uint64_t rsdk4_record_kept(const vg_reader *record) { return xs_record_kept(MAGIC4, record, 2u, NULL); }
