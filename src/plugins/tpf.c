/* tpf.c - the TPF format plugin, version 1 (vgplugin.h): FromSoftware's texture packs ("*.tpf": Demon's Souls, Dark
 * Souls, Bloodborne, …; PC, Xbox 360, PS3, PS4 and Xbox One forms). Over the shared engine (vgseg.h): every texture
 * is a stored range. It reads no side inputs.
 *
 * THE FORMAT. "TPF\0", the data's size, the texture count, the PLATFORM (0 PC, 1 Xbox 360, 2 PS3, 4 PS4, 5 Xbox One),
 * a flag (0-3), the name encoding (1 UTF-16, else Shift-JIS bytes) and 0; words big-endian on Xbox 360 and PS3. Then
 * per texture: its data's offset and size, format, type, mipmaps and flags bytes; off PC its width and height (2 bytes
 * each) and 4 more bytes (Xbox 360: 0; PS3: one word, and another when the flag is not 0; PS4 and Xbox One: the
 * texture count and 0xD); its name's offset; 0 or 1 (a float block follows); on PS4 and Xbox One a DXGI format; and
 * the float block when there is one (a word, then its length and that many bytes). Texture data whose flags are 2 or 3
 * is DCX-compressed: that member holds the DCX (decoded by its own plugin).
 *
 * MEMBERS: every texture, by its name (NUL-terminated, at its offset), as a path ('\' and '/' separate folders); a
 * texture without a readable name is "#" and its index. Duplicates get "~2", … Recognised: "TPF\0", a known platform
 * and a texture table that fits the file.
 */
#include "arcnames.h"
#include "vgseg.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char MAGIC[8] = { 'V', 'G', 'T', 'P', 'F', '1', 0, 0 };
#define WHO "tpf"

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

static uint32_t gx32(const unsigned char *p, int be)
{
    return be ? (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]
              : (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* a cursor over the texture table (read whole: it lies before the data) */
typedef struct cur { const unsigned char *p; size_t n, i; int bad; } cur;
static uint32_t take32(cur *c, int be)
{
    if (c->n - c->i < 4) { c->bad = 1; c->i = c->n; return 0; }
    uint32_t v = gx32(c->p + c->i, be);
    c->i += 4;
    return v;
}
static void skip(cur *c, size_t k) { if (c->n - c->i < k) { c->bad = 1; c->i = c->n; } else c->i += k; }

static int head(const unsigned char *h, uint64_t size, int *be, uint32_t *count, unsigned *platform)
{
    if (size < 16 || memcmp(h, "TPF\0", 4) != 0) return 0;
    *platform = h[12];
    if (*platform != 0 && *platform != 1 && *platform != 2 && *platform != 4 && *platform != 5) return 0;
    if (h[13] > 3 || h[14] > 2 || h[15] != 0) return 0;
    *be = *platform == 1 || *platform == 2;
    *count = gx32(h + 8, *be);
    return *count <= VG_MAX_MEMBERS && (uint64_t)*count * 20 <= size - 16;
}

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[16];
    int be;
    uint32_t count;
    unsigned platform;
    if (c->size < 16 || rd(c, 0, h, 16) != VG_OK || !head(h, c->size, &be, &count, &platform)) { seterr(err, errlen, "tpf: not a TPF this plugin reads"); return VG_ERR; }
    unsigned flag2 = h[13], enc = h[14];
    /* the table: at most 64 + 256 bytes per texture with its float block, and never past the file */
    uint64_t tn = c->size - 16;
    if (tn > (uint64_t)count * 4096 + 4096) tn = (uint64_t)count * 4096 + 4096;
    unsigned char *t = malloc((size_t)tn + 1), *tmp = malloc(2 * (size_t)VG_MAX_PATH + 2);
    char *name = malloc(3 * (size_t)VG_MAX_PATH + 32);
    int rc = VG_ERR;
    if (!t || !tmp || !name) { seterr(err, errlen, "tpf: out of memory"); goto done; }
    if (rd(c, 16, t, (size_t)tn) != VG_OK) { seterr(err, errlen, "tpf: the texture table does not read"); goto done; }
    cur k = { t, (size_t)tn, 0, 0 };
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t off = take32(&k, be), size = take32(&k, be);
        skip(&k, 4);                                            /* format, type, mipmaps, flags */
        if (platform != 0) {
            skip(&k, 4);                                        /* width, height */
            if (platform == 1) skip(&k, 4);
            else if (platform == 2) { skip(&k, 4); if (flag2) skip(&k, 4); }
            else skip(&k, 8);
        }
        uint64_t no = take32(&k, be);
        uint32_t fl = take32(&k, be);
        if (platform == 4 || platform == 5) skip(&k, 4);
        if (fl > 1) { seterr(err, errlen, "tpf: texture %u's float flag is %u", i, fl); goto done; }
        if (fl) { skip(&k, 4); uint32_t L = take32(&k, be); skip(&k, L); }
        if (k.bad) { seterr(err, errlen, "tpf: the texture table runs past its end"); goto done; }
        /* the name */
        long nl = -1;
        if (no < c->size) {
            size_t unit = enc == 1 ? 2 : 1, max = (size_t)VG_MAX_PATH * unit;
            uint64_t avail = c->size - no;
            size_t got = avail < max ? (size_t)avail : max;
            got -= got % unit;
            if (rd(c, no, tmp, got) == VG_OK)
                for (size_t j = 0; j + unit <= got; j += unit)
                    if (tmp[j] == 0 && (unit == 1 || tmp[j + 1] == 0)) {
                        if (unit == 1) { memcpy(name, tmp, j); nl = (long)j; }
                        else nl = (long)vgs_utf16_to_utf8(tmp, j / 2, be, name);
                        break;
                    }
        }
        if (nl <= 0) nl = snprintf(name, 32, "#%u", i);
        if (off > c->size || size > c->size - off) { seterr(err, errlen, "tpf: texture %u's data runs past the end", i); goto done; }
        vgs_add_file(P, name, (size_t)nl);
        if (size) vgs_add_piece(P, off, size, size, VGS_STORED);
    }
    if (P->oom) { seterr(err, errlen, "tpf: out of memory"); goto done; }
    rc = VG_OK;
done:
    free(t);
    free(tmp);
    free(name);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int tpf_recognise(const vg_reader *c)
{
    unsigned char h[16];
    int be;
    uint32_t count;
    unsigned platform;
    return c->size >= 16 && rd(c, 0, h, 16) == VG_OK && head(h, c->size, &be, &count, &platform);
}

static int tpf_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_list_parsed(&P, c->size, 0, WHO, fn, user, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

static int tpf_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_decode_parsed(c, &P, MAGIC, WHO, content, record, NULL, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

VGS_ENCODERS(tpf, MAGIC, WHO)

const vg_plugin vg_plugin_tpf = {
    VG_PLUGIN_ABI, "TPF", 1,
    "FromSoftware texture pack (TPF: PC, Xbox 360, PS3, PS4, Xbox One): its textures stored",
    tpf_recognise, tpf_list, tpf_decode, tpf_encoded_size, tpf_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = tpf_record_kept
};
