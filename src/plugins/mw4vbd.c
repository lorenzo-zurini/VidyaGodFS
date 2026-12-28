/* mw4vbd.c - the MW4VBD format plugin, version 1 (vgplugin.h): MechWarrior 4's resource files (.mw4: maps, missions,
 * mechs; Vengeance, Black Knight, Mercenaries and their MekTek builds). Listed only: every file is one range of the
 * resource file. It reads no side inputs.
 *
 * THE FORMAT (little-endian), as read from the games' files: "#VBD", a version (4), a 32-bit field (0x3F in every file
 * seen), where the data begins (32-bit: the header and the directory end there), and the number of files twice (16-bit
 * each). The DIRECTORY from byte 20: per file a FILETIME (64-bit), its size, its stored size and its offset from the
 * data's start (32-bit each), its number (16-bit), its name's length (a byte) and its name ('\' between folders). The
 * directory ends exactly where the data begins. A file whose stored size equals its size is stored as it is (WAVs,
 * textures); a smaller one is compressed by a codec not identified yet (its first byte 0, then a byte that grows with
 * the data's size; not zlib, deflate or PKWARE DCL): such a file is kept as ITS OWN UNIT, the member
 * "<path>.vbdz" holding its stored bytes, so a later version that decodes the codec lists its decoded bytes instead.
 * MEMBERS: every file under its path (".vbdz" added when compressed), one range of the resource file.
 * Recognised: "#VBD", version 4, both counts equal, and a directory that ends exactly where the data begins.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "mw4vbd"
#define VBD_DIR_MAX (64u << 20)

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
static uint32_t le16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t le32(const unsigned char *p) { return le16(p) | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static int parse(const vg_reader *c, vgarc_entry **out, size_t *nout, char **names, char *err, size_t errlen)
{
    unsigned char h[20];
    if (c->size < 20 || rd(c, 0, h, 20) != VG_OK || memcmp(h, "#VBD", 4) != 0 || le32(h + 4) != 4) {
        seterr(err, errlen, WHO ": not a MechWarrior 4 resource file (\"#VBD\", version 4)");
        return VG_ERR;
    }
    const uint32_t base = le32(h + 12), n = le16(h + 16);
    if (le16(h + 18) != n || base < 20 || base > c->size || base > VBD_DIR_MAX || (uint64_t)n * 23 > base - 20) {
        seterr(err, errlen, WHO ": its header does not add up");
        return VG_ERR;
    }
    unsigned char *d = malloc(base - 20 + 1);
    vgarc_entry *e = calloc(n ? n : 1, sizeof *e);
    char *nm = malloc((size_t)n * 6 + (base - 20) + 1);
    int rc = VG_ERR;
    if (!d || !e || !nm) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    if (rd(c, 20, d, base - 20) != VG_OK) { seterr(err, errlen, WHO ": the directory does not read"); goto done; }
    size_t i = 0, nn = 0;
    const size_t dl = base - 20;
    for (uint32_t k = 0; k < n; ++k) {
        if (dl - i < 23 || dl - i - 23 < d[i + 22]) { seterr(err, errlen, WHO ": the directory ends inside an entry"); goto done; }
        const uint32_t us = le32(d + i + 8), cs = le32(d + i + 12), off = le32(d + i + 16), l = d[i + 22];
        if ((uint64_t)off + cs > c->size - base) { seterr(err, errlen, WHO ": file %u lies outside the data", k); goto done; }
        if (cs > us) { seterr(err, errlen, WHO ": file %u is stored larger than it is", k); goto done; }
        memcpy(nm + nn, d + i + 23, l);
        size_t len = l;
        if (cs != us) { memcpy(nm + nn + len, ".vbdz", 5); len += 5; }
        e[k].name = (const unsigned char *)(uintptr_t)nn;
        e[k].name_n = len;
        e[k].at = cs ? base + (uint64_t)off : 0;
        e[k].n = cs;
        nn += len;
        i += 23 + (size_t)l;
    }
    if (i != dl) { seterr(err, errlen, WHO ": %zu bytes between the directory and the data", dl - i); goto done; }
    for (uint32_t k = 0; k < n; ++k) e[k].name = (const unsigned char *)nm + (uintptr_t)e[k].name;
    *out = e;
    *nout = n;
    *names = nm;
    e = NULL;
    nm = NULL;
    rc = VG_OK;
done:
    free(d);
    free(e);
    free(nm);
    return rc;
}

static int vbd_recognise(const vg_reader *c)
{
    vgarc_entry *e;
    size_t n;
    char *nm;
    if (parse(c, &e, &n, &nm, NULL, 0) != VG_OK) return 0;
    free(e);
    free(nm);
    return 1;
}
static int vbd_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgarc_entry *e;
    size_t n;
    char *nm;
    if (parse(c, &e, &n, &nm, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgarc_emit(e, n, 0, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
    free(e);
    free(nm);
    return rc;
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t mw4vbd2_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_mw4vbd = {
    VG_PLUGIN_ABI, "MW4VBD", 1,
    "MechWarrior 4 resource file (.mw4, \"#VBD\"): files as ranges; compressed ones kept whole as \"<path>.vbdz\" (codec not identified)",
    vbd_recognise, vbd_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

/* ---- MW4VBD 2: the compressed files decoded -------------------------------------------------------------------------
 *
 * Version 2 lists the same files under their own paths (no ".vbdz"), every one decoded: a compressed file is the game's
 * LZW (mw4lzw.h), made again exactly by its encoder; what follows the stream's end code (3 bytes in every file of the
 * games: the tool's buffer flush) is kept as the piece's parameters. Over the shared engine xseg.h; a stream that does
 * not decode, or that the encoder does not make again, is kept RAW (its decoded bytes still the member's when it
 * decoded). RECORD LAYOUT MW4VBD/2 = XSEG/1 with magic "VGMW4VB2": the header and directory are the gaps; a compressed
 * file's parameters are the bytes after its stream. Version 1 stays as it was.
 */
#include "mw4lzw.h"
#include "xseg.h"

static const char MAGIC2[8] = { 'V', 'G', 'M', 'W', '4', 'V', 'B', '2' };

static int z_decode(void *ctx, const unsigned char *src, uint64_t n, unsigned char *dec, uint64_t dn, unsigned char **par, size_t *pn)
{
    (void)ctx;
    size_t used;
    if (mw4lzw_decode(src, (size_t)n, dec, (size_t)dn, &used) != 0 || used > n) return VG_ERR;
    *pn = (size_t)(n - used);
    *par = malloc(*pn ? *pn : 1);
    if (!*par) return VG_ERR;
    memcpy(*par, src + used, *pn);
    return VG_OK;
}

static int z_make(void *ctx, const unsigned char *dec, uint64_t dn, const unsigned char *par, size_t pn, unsigned char *out, uint64_t n)
{
    (void)ctx;
    if (pn > n) return VG_ERR;
    const size_t m = mw4lzw_encode(dec, (size_t)dn, out, (size_t)(n - pn));
    if (m != n - pn) return VG_ERR;
    memcpy(out + m, par, pn);
    return VG_OK;
}
static const xs_codec CODECS2[2] = { { NULL, NULL }, { z_decode, z_make } };

static int parse2(const vg_reader *c, xs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[20];
    if (c->size < 20 || rd(c, 0, h, 20) != VG_OK || memcmp(h, "#VBD", 4) != 0 || le32(h + 4) != 4) {
        seterr(err, errlen, WHO ": not a MechWarrior 4 resource file (\"#VBD\", version 4)");
        return VG_ERR;
    }
    const uint32_t base = le32(h + 12), n = le16(h + 16);
    if (le16(h + 18) != n || base < 20 || base > c->size || base > VBD_DIR_MAX || (uint64_t)n * 23 > base - 20) {
        seterr(err, errlen, WHO ": its header does not add up");
        return VG_ERR;
    }
    unsigned char *d = malloc(base - 20 + 1);
    int rc = VG_ERR;
    if (!d || rd(c, 20, d, base - 20) != VG_OK) { seterr(err, errlen, WHO ": the directory does not read"); goto done; }
    size_t i = 0;
    const size_t dl = base - 20;
    for (uint32_t k = 0; k < n; ++k) {
        if (dl - i < 23 || dl - i - 23 < d[i + 22]) { seterr(err, errlen, WHO ": the directory ends inside an entry"); goto done; }
        const uint32_t us = le32(d + i + 8), cs = le32(d + i + 12), off = le32(d + i + 16), l = d[i + 22];
        if ((uint64_t)off + cs > c->size - base) { seterr(err, errlen, WHO ": file %u lies outside the data", k); goto done; }
        if (cs > us) { seterr(err, errlen, WHO ": file %u is stored larger than it is", k); goto done; }
        if (cs != us && us > XS_PIECE_MAX) { seterr(err, errlen, WHO ": file %u decodes to %u bytes", k, us); goto done; }
        xs_add(P, d + i + 23, l, base + (uint64_t)off, cs, cs == us ? cs : us, cs == us ? 0 : 1);
        i += 23 + (size_t)l;
    }
    if (i != dl) { seterr(err, errlen, WHO ": %zu bytes between the directory and the data", dl - i); goto done; }
    if (P->oom) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    rc = VG_OK;
done:
    free(d);
    if (rc != VG_OK) xs_parse_free(P);
    return rc;
}

static int vbd2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    xs_parse P;
    if (parse2(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = xs_list(&P, c->size, 0, WHO, fn, user, err, errlen);
    xs_parse_free(&P);
    return rc;
}
static int vbd2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    xs_parse P;
    if (parse2(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = xs_decode(c, &P, MAGIC2, WHO, CODECS2, 2, NULL, content, record, NULL, err, errlen);
    xs_parse_free(&P);
    return rc;
}
static uint64_t vbd2_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t el) { return xs_encoded_size(MAGIC2, WHO, c, r, e, el); }
static void *vbd2_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t el)
{
    return xs_encoder_open(MAGIC2, WHO, CODECS2, 2, NULL, NULL, c, r, e, el);
}

const vg_plugin vg_plugin_mw4vbd2 = {
    VG_PLUGIN_ABI, "MW4VBD", 2,
    "MechWarrior 4 resource file (.mw4, \"#VBD\"): every file decoded, the game's LZW made again exactly",
    vbd_recognise, vbd2_list, vbd2_decode, vbd2_encoded_size, vbd2_encoder_open, xs_encode, xs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = mw4vbd2_record_kept
};

/* ---- record_kept (vgplugin.h): a stream's parameters are the bytes after it (the tool's buffer flush): exact; RAW pieces
 * (MekTek's wrapped files, which the codec does not read) keep their bytes ---- */
static uint64_t mw4vbd2_record_kept(const vg_reader *record) { return xs_record_kept(MAGIC2, record, 2u, NULL); }
