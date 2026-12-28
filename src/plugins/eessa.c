/* eessa.c - the EESSA format plugin, version 1 (vgplugin.h): Empire Earth's archives (.ssa: data.ssa, the campaigns'
 * EETheBritish.ssa, AOCAsian.ssa, …). Over the shared engine xseg.h: a file is stored, or PKWARE DCL-imploded, which
 * pkimp.h makes again exactly as PKWARE's implode made it. It reads no side inputs.
 *
 * THE FORMAT (little-endian), as read from the game's eight archives: "rass", a version (1), a 32-bit 0, and the
 * directory's length in bytes; then the DIRECTORY from byte 16: per file the name's length (32-bit, its NUL counted),
 * the name ('\' between folders), its first and last byte in the archive (32-bit each, the last inclusive) and its size
 * (the last minus the first plus one). The files' data follows, back to back.
 * A FILE is stored (a JPEG, a WAV) or "PK01", its decoded size (32-bit), a 32-bit field (0 in every file seen) and a
 * PKWARE DCL implode stream (dcl.h) to the file's end.
 * MEMBERS: every file under its path, its decoded bytes (a PK01 file stating more than xseg's XS_PIECE_MAX: its bytes as
 * they are).
 * RECORD LAYOUT EESSA/1 = xseg.h's XSEG/1 with magic "VGEESSA1"; a PK01 file's parameters: its 32-bit field, the
 * stream's literal mode and dictionary bits (its first two bytes), how many of implode's bytes it keeps (32-bit) and
 * the bytes after them (pkimp.h's tail).
 * Recognised: "rass", version 1, and a directory that fits in the archive.
 */
#include "xseg.h"
#include "pkimp.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char MAGIC[8] = { 'V', 'G', 'E', 'E', 'S', 'S', 'A', '1' };
#define WHO "eessa"
#define SSA_DIR_MAX (64u << 20)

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
static void w32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

/* ---- PK01: a PKWARE DCL stream ---------------------------------------------------------------------------------------- */

static int c_decode(void *ctx, const unsigned char *src, uint64_t n, unsigned char *dec, uint64_t dn, unsigned char **par, size_t *pn)
{
    (void)ctx;
    if (n < 14 || memcmp(src, "PK01", 4) != 0 || le32(src + 4) != dn) return VG_ERR;
    pki *w = pki_new();
    if (!w) return VG_ERR;
    size_t keep = 0;
    int rc = VG_ERR;
    if (pki_explode(w, src + 12, (size_t)n - 12, dec, (size_t)dn) == 0 && pki_match(w, src + 12, (size_t)n - 12, dec, (size_t)dn, &keep) == 0) {
        const size_t tail = (size_t)n - 12 - keep;
        *par = malloc(10 + tail);
        if (*par) {
            memcpy(*par, src + 8, 4);
            (*par)[4] = src[12];
            (*par)[5] = src[13];
            w32(*par + 6, (uint32_t)keep);
            memcpy(*par + 10, src + 12 + keep, tail);
            *pn = 10 + tail;
            rc = VG_OK;
        }
    }
    pki_free(w);
    return rc;
}

static int c_make(void *ctx, const unsigned char *dec, uint64_t dn, const unsigned char *par, size_t pn, unsigned char *out, uint64_t n)
{
    (void)ctx;
    if (pn < 10 || n < 12 || dn > UINT32_MAX) return VG_ERR;
    const size_t keep = le32(par + 6), tail = pn - 10;
    if (keep > n - 12 || tail != n - 12 - keep) return VG_ERR;
    memcpy(out, "PK01", 4);
    w32(out + 4, (uint32_t)dn);
    memcpy(out + 8, par, 4);
    pki *w = pki_new();
    if (!w) return VG_ERR;
    size_t len = 0;
    int rc = pki_implode(w, dec, (size_t)dn, par[4], par[5], out + 12, keep, &len) == 0 && len >= keep ? VG_OK : VG_ERR;
    pki_free(w);
    if (rc == VG_OK) memcpy(out + 12 + keep, par + 10, tail);
    return rc;
}
static const xs_codec CODECS[2] = { { NULL, NULL }, { c_decode, c_make } };

/* ---- the directory --------------------------------------------------------------------------------------------------- */

static int header(const vg_reader *c, uint32_t *dl)
{
    unsigned char h[16];
    if (c->size < 16 || rd(c, 0, h, 16) != VG_OK || memcmp(h, "rass", 4) != 0 || le32(h + 4) != 1) return 0;
    *dl = le32(h + 12);
    return *dl <= SSA_DIR_MAX && *dl <= c->size - 16;
}

static int parse(const vg_reader *c, xs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    uint32_t dl;
    if (!header(c, &dl)) { seterr(err, errlen, WHO ": not an Empire Earth archive (\"rass\", version 1)"); return VG_ERR; }
    unsigned char *d = malloc(dl ? dl : 1);
    int rc = VG_ERR;
    if (!d || rd(c, 16, d, dl) != VG_OK) { seterr(err, errlen, WHO ": the directory does not read"); goto done; }
    size_t i = 0;
    while (i < dl) {
        if (dl - i < 4) goto cut;
        const uint32_t l = le32(d + i);
        if (l > dl - i - 4 || dl - i - 4 - l < 12) goto cut;
        const unsigned char *nm = d + i + 4;
        const uint32_t a = le32(nm + l), b = le32(nm + l + 4), s = le32(nm + l + 8);
        size_t nn = l;
        while (nn && nm[nn - 1] == 0) --nn;
        if (s && ((uint64_t)b + 1 != (uint64_t)a + s || (uint64_t)a + s > c->size || a < 16ull + dl)) {
            seterr(err, errlen, WHO ": a file's place does not add up or lies outside the data");
            goto done;
        }
        uint64_t dn = s;
        uint32_t kind = 0;
        unsigned char h[8];
        if (s >= 14 && rd(c, a, h, 8) == VG_OK && memcmp(h, "PK01", 4) == 0 && le32(h + 4) <= XS_PIECE_MAX) { dn = le32(h + 4); kind = 1; }
        xs_add(P, nm, nn, a, s, dn, kind);
        i += 16 + (size_t)l;
    }
    if (P->oom) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    rc = VG_OK;
    goto done;
cut:
    seterr(err, errlen, WHO ": the directory ends inside an entry");
done:
    free(d);
    if (rc != VG_OK) xs_parse_free(P);
    return rc;
}

static int ss_recognise(const vg_reader *c)
{
    uint32_t dl;
    return header(c, &dl);
}
static int ss_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    xs_parse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = xs_list(&P, c->size, 0, WHO, fn, user, err, errlen);
    xs_parse_free(&P);
    return rc;
}
static int ss_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    xs_parse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = xs_decode(c, &P, MAGIC, WHO, CODECS, 2, NULL, content, record, NULL, err, errlen);
    xs_parse_free(&P);
    return rc;
}
static uint64_t ss_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t el) { return xs_encoded_size(MAGIC, WHO, c, r, e, el); }
static void *ss_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t el)
{
    return xs_encoder_open(MAGIC, WHO, CODECS, 2, NULL, NULL, c, r, e, el);
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t eessa_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_eessa = {
    VG_PLUGIN_ABI, "EESSA", 1,
    "Empire Earth archive (.ssa, \"rass\"): files stored or PKWARE DCL-imploded (\"PK01\"), made again by PKWARE's implode",
    ss_recognise, ss_list, ss_decode, ss_encoded_size, ss_encoder_open, xs_encode, xs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = eessa_record_kept
};

/* ---- record_kept (vgplugin.h): a PK01 file's parameters (its field, the stream's mode and dictionary bits, how many of
 * implode's bytes it keeps and the bytes after them) are exact; RAW pieces keep their bytes ---- */
static uint64_t eessa_record_kept(const vg_reader *record) { return xs_record_kept(MAGIC, record, 2u, NULL); }
