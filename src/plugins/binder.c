/* binder.c - FromSoftware's binders (vgplugin.h): the BND plugin, version 1 (BND3: Demon's Souls, Dark Souls; BND4:
 * Dark Souls II and III, Bloodborne, Sekiro), and the BXF plugin, version 1, the split binders whose header is one file
 * (BHF3, BHF4: "*.bhd", "*.tpfbhd", "*.hkxbhd", …) and whose data is another (BDF3, BDF4: "*.bdt", "*.tpfbdt",
 * "*.hkxbdt"). Over the shared engine (vgseg.h): every file of a binder is a stored range (a member that is itself
 * compressed, a DCX, is decoded by its own plugin).
 *
 * BND3 / BHF3 (0x20 bytes, then the file headers): the magic, a version string of 8 bytes, the FORMAT byte, a
 * big-endian byte, a bit-big-endian byte, 0, the file count, the headers' end (BND3) or 0, two words. The words are
 * big-endian when the big-endian byte is set or the format has its big-endian bit. A file header: flags (1 byte), 3
 * zeros, its size, its offset (8 bytes with long offsets, else 4), then its id, its name's offset and its decoded size,
 * each only when the format has ids, names, compression. BDF3: "BDF3", the version, 4 zeros: 16 bytes.
 * BND4 / BHF4 (0x40 bytes): the magic, two flags, 3 zeros, a big-endian byte, an inverted bit-big-endian byte, 0, the
 * file count, 0x40 (8 bytes), the version (8), the file header size (8), the headers' end (8), a Unicode byte, the
 * format byte, an extended byte, 0, 4 zeros, the hash table's offset or 0 (8). A file header (the stated size apart):
 * flags, 3 zeros, -1, its size (8), its decoded size (8, with compression), its offset (8 with long offsets, else 4),
 * its id, its name's offset. Names are UTF-16 (BND4 with the Unicode byte: little-endian unless big-endian) or
 * Shift-JIS bytes, NUL-terminated. BDF4: "BDF4", the flags, big-endian bytes, 0x30, the version: 48 bytes.
 * THE FORMAT BYTE is read bit-reversed unless the bit-big-endian byte says otherwise (or its bit 0 is set and bit 7
 * clear), as SoulsFormats reads it: 0x01 big-endian, 0x02 ids, 0x04 and 0x08 names, 0x10 long offsets, 0x20
 * compression.
 *
 * MEMBERS: every file, by its name as a path ('\' separates folders: "N:/SPRJ/data/INTERROOT_ps4/chr/c3061/c3061.flver");
 * a file without a name is its id ("200"), or "#" and its index without one either. Names that are not UTF-8 (the
 * Shift-JIS ones) are read as Windows-1252 (arcnames.h). Duplicates get "~2", … Each file's data (its stated size at
 * its offset; a file flagged compressed is its compressed bytes) is a member VG_IN_CONTENT.
 * BXF reads ONE SIDE INPUT: the header file (BHF3 or BHF4), whose offsets are the data file's; the container is the
 * data file (BDF3 or BDF4). Its record keeps the data file's bytes outside the files; the header file stays a file of
 * its own (it is never copied into the record).
 */
#include "arcnames.h"
#include "vgseg.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char MAGIC_BND[8] = { 'V', 'G', 'B', 'N', 'D', '1', 0, 0 };
static const char MAGIC_BXF[8] = { 'V', 'G', 'B', 'X', 'F', '1', 0, 0 };

enum { FMT_BE = 0x01, FMT_IDS = 0x02, FMT_NAMES = 0x0C, FMT_LONG = 0x10, FMT_COMP = 0x20 };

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

static uint64_t gx(const unsigned char *p, int n, int be)
{
    uint64_t v = 0;
    for (int i = 0; i < n; ++i) v |= (uint64_t)p[i] << (8 * (be ? n - 1 - i : i));
    return v;
}

static unsigned rev8(unsigned b)
{
    unsigned r = 0;
    for (int i = 0; i < 8; ++i) if (b & (1u << i)) r |= 0x80u >> i;
    return r;
}

static unsigned read_format(unsigned raw, int bitbig)
{
    int reverse = bitbig || ((raw & 1) && !(raw & 0x80));
    return reverse ? raw : rev8(raw);
}

/* a binder's header, read from h (its first bytes) */
typedef struct bhead {
    int v4;                    /* 4: BND4/BHF4, else 3 */
    int be, unicode;
    unsigned format;
    uint64_t count, stride, first;      /* the file headers: how many, how long each, where the first is */
} bhead;

/* the header of a BND3/BND4 (split 0) or BHF3/BHF4 (split 1); 0 when it is not one */
static int head(const unsigned char *h, uint64_t avail, uint64_t size, int split, bhead *b)
{
    memset(b, 0, sizeof *b);
    if (avail < 0x20) return 0;
    const char *m3 = split ? "BHF3" : "BND3", *m4 = split ? "BHF4" : "BND4";
    if (memcmp(h, m3, 4) == 0) {
        unsigned bitbig = h[0x0E];
        if (h[0x0F] != 0 || h[0x0D] > 1 || bitbig > 1) return 0;
        b->v4 = 0;
        b->format = read_format(h[0x0C], bitbig);
        b->be = h[0x0D] || (b->format & FMT_BE);
        b->count = gx(h + 0x10, 4, b->be);
        b->stride = 4 + 4 + ((b->format & FMT_LONG) ? 8 : 4) + ((b->format & FMT_IDS) ? 4 : 0) + ((b->format & FMT_NAMES) ? 4 : 0) +
                    ((b->format & FMT_COMP) ? 4 : 0);
        b->first = 0x20;
    } else if (memcmp(h, m4, 4) == 0) {
        if (avail < 0x40 || h[0x06] || h[0x07] || h[0x08] || h[0x0B] || h[0x09] > 1 || h[0x0A] > 1 || h[0x30] > 1) return 0;
        b->v4 = 1;
        b->be = h[0x09];
        int bitbig = !h[0x0A];
        b->unicode = h[0x30];
        b->format = read_format(h[0x31], bitbig);
        b->count = gx(h + 0x0C, 4, b->be);
        if (gx(h + 0x10, 8, b->be) != 0x40) return 0;
        b->stride = gx(h + 0x20, 8, b->be);
        uint64_t need = 4 + 4 + 8 + ((b->format & FMT_COMP) ? 8 : 0) + ((b->format & FMT_LONG) ? 8 : 4) + ((b->format & FMT_IDS) ? 4 : 0) +
                        ((b->format & FMT_NAMES) ? 4 : 0);
        if (b->stride < need || b->stride > 256) return 0;
        b->first = 0x40;
    } else return 0;
    if (b->count > VG_MAX_MEMBERS || b->count * b->stride > size - b->first || b->first > size) return 0;
    return 1;
}

/* a name at `at` of r: NUL-terminated bytes (or UTF-16 units), as UTF-8 into out (room: 3 * VG_MAX_PATH); its length,
 * or -1 */
static long read_name(const vg_reader *r, uint64_t at, int unicode, int be, char *out, unsigned char *tmp)
{
    size_t unit = unicode ? 2 : 1, max = (size_t)VG_MAX_PATH * unit, got = 0;
    if (at >= r->size) return -1;
    while (got < max) {
        size_t k = 256;
        if (k > r->size - at - got) k = (size_t)(r->size - at - got);
        k -= k % unit;
        if (!k) return -1;
        if (rd(r, at + got, tmp + got, k) != VG_OK) return -1;
        for (size_t i = got; i + unit <= got + k; i += unit) {
            if (tmp[i] == 0 && (unit == 1 || tmp[i + 1] == 0)) {
                if (!unicode) { memcpy(out, tmp, i); return (long)i; }
                return (long)vgs_utf16_to_utf8(tmp, i / 2, be, out);
            }
        }
        got += k;
    }
    return -1;
}

/* the files of a binder whose headers are in hr (at hb's place) and whose data is in dr (data_min: where data may
 * begin) */
static int files(const vg_reader *hr, const bhead *b, const vg_reader *dr, const char *who, vgs_parse *P, char *err, size_t errlen)
{
    size_t n = (size_t)(b->count * b->stride);
    unsigned char *e = malloc(n + 1), *tmp = malloc(2 * (size_t)VG_MAX_PATH + 512);
    char *name = malloc(3 * (size_t)VG_MAX_PATH + 32);
    int rc = VG_ERR;
    if (!e || !tmp || !name) { seterr(err, errlen, "%s: out of memory", who); goto done; }
    if (rd(hr, b->first, e, n) != VG_OK) { seterr(err, errlen, "%s: the file headers do not read", who); goto done; }
    for (uint64_t i = 0; i < b->count; ++i) {
        const unsigned char *r = e + i * b->stride;
        size_t p = 4;
        if (r[1] || r[2] || r[3]) { seterr(err, errlen, "%s: file header %llu is not one", who, (unsigned long long)i); goto done; }
        if (b->v4) { if (gx(r + 4, 4, b->be) != 0xFFFFFFFFu) { seterr(err, errlen, "%s: file header %llu is not one", who, (unsigned long long)i); goto done; } p += 4; }
        uint64_t size = gx(r + p, b->v4 ? 8 : 4, b->be);
        p += b->v4 ? 8 : 4;
        if (b->v4 && (b->format & FMT_COMP)) p += 8;
        uint64_t off = gx(r + p, (b->format & FMT_LONG) ? 8 : 4, b->be);
        p += (b->format & FMT_LONG) ? 8 : 4;
        int64_t id = -1;
        if (b->format & FMT_IDS) { id = (int32_t)gx(r + p, 4, b->be); p += 4; }
        long nl = -1;
        if (b->format & FMT_NAMES) {
            uint64_t no = gx(r + p, 4, b->be);
            nl = read_name(hr, no, b->v4 && b->unicode, b->be, name, tmp);
            if (nl < 0) { seterr(err, errlen, "%s: file %llu's name does not read", who, (unsigned long long)i); goto done; }
        }
        if (nl <= 0) {
            if (id >= 0) nl = snprintf(name, 32, "%lld", (long long)id);
            else nl = snprintf(name, 32, "#%llu", (unsigned long long)i);
        }
        if (off > dr->size || size > dr->size - off) { seterr(err, errlen, "%s: file %llu's data runs past the end", who, (unsigned long long)i); goto done; }
        vgs_add_file(P, name, (size_t)nl);
        if (size) vgs_add_piece(P, off, size, size, VGS_STORED);
    }
    if (P->oom) { seterr(err, errlen, "%s: out of memory", who); goto done; }
    rc = VG_OK;
done:
    free(e);
    free(tmp);
    free(name);
    return rc;
}

/* ---- BND ---------------------------------------------------------------------------------------------------------- */

static int bnd_parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[0x40];
    uint64_t avail = c->size < sizeof h ? c->size : sizeof h;
    bhead b;
    if (rd(c, 0, h, (size_t)avail) != VG_OK || !head(h, avail, c->size, 0, &b)) { seterr(err, errlen, "bnd: not a BND3 or BND4 this plugin reads"); return VG_ERR; }
    if (files(c, &b, c, "bnd", P, err, errlen) != VG_OK) { vgs_parse_free(P); return VG_ERR; }
    return VG_OK;
}

static int bnd_recognise(const vg_reader *c)
{
    unsigned char h[0x40];
    uint64_t avail = c->size < sizeof h ? c->size : sizeof h;
    bhead b;
    return avail >= 0x20 && rd(c, 0, h, (size_t)avail) == VG_OK && head(h, avail, c->size, 0, &b);
}

static int bnd_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgs_parse P;
    if (bnd_parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_list_parsed(&P, c->size, 0, "bnd", fn, user, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

static int bnd_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vgs_parse P;
    if (bnd_parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_decode_parsed(c, &P, MAGIC_BND, "bnd", content, record, NULL, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

VGS_ENCODERS(bnd, MAGIC_BND, "bnd")

const vg_plugin vg_plugin_bnd = {
    VG_PLUGIN_ABI, "BND", 1,
    "FromSoftware binder BND3 (Demon's Souls, Dark Souls) and BND4 (Dark Souls II/III, Bloodborne, Sekiro): its files stored",
    bnd_recognise, bnd_list, bnd_decode, bnd_encoded_size, bnd_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = bnd_record_kept
};

/* ---- BXF: the data file, with the header file as its side input ------------------------------------------------- */

static int bdf_version(const vg_reader *c)
{
    unsigned char h[0x30];
    if (c->size >= 0x30 && rd(c, 0, h, 0x30) == VG_OK && memcmp(h, "BDF4", 4) == 0) return 4;
    if (c->size >= 0x10 && rd(c, 0, h, 0x10) == VG_OK && memcmp(h, "BDF3", 4) == 0) return 3;
    return 0;
}

static int bxf_parse(const vg_reader *c, const vg_reader *side, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[0x40];
    uint64_t avail = side->size < sizeof h ? side->size : sizeof h;
    bhead b;
    int v = bdf_version(c);
    if (!v) { seterr(err, errlen, "bxf: the data file is not a BDF3 or BDF4"); return VG_ERR; }
    if (rd(side, 0, h, (size_t)avail) != VG_OK || !head(h, avail, side->size, 1, &b) || (b.v4 ? 4 : 3) != v) {
        seterr(err, errlen, "bxf: the side input is not the BHF%d header of this data file", v); return VG_ERR;
    }
    if (files(side, &b, c, "bxf", P, err, errlen) != VG_OK) { vgs_parse_free(P); return VG_ERR; }
    return VG_OK;
}

static int bxf_recognise(const vg_reader *c) { return bdf_version(c) != 0; }

static int bxf_list(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgs_parse P;
    if (bxf_parse(c, &sides[0], &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_list_parsed(&P, c->size, 0, "bxf", fn, user, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

static int bxf_decode(const vg_reader *c, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vgs_parse P;
    if (bxf_parse(c, &sides[0], &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_decode_parsed(c, &P, MAGIC_BXF, "bxf", content, record, NULL, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

static uint64_t bxf_encoded_size(const vg_reader *c, const vg_reader *r, const vg_reader *sides, char *e, size_t el)
{
    (void)sides;
    return vgs_encoded_size(MAGIC_BXF, "bxf", c, r, e, el);
}

static void *bxf_encoder_open(const vg_reader *c, const vg_reader *r, const vg_reader *sides, char *e, size_t el)
{
    (void)sides;
    return vgs_encoder_open(MAGIC_BXF, "bxf", c, r, e, el);
}

const vg_plugin vg_plugin_bxf = {
    VG_PLUGIN_ABI, "BXF", 1,
    "FromSoftware split binder: the data file (BDF3/BDF4: .bdt, .tpfbdt, .hkxbdt) with its header file (BHF3/BHF4: .bhd, "
    ".tpfbhd, .hkxbhd) as its one side input; its files stored",
    bxf_recognise, NULL, NULL, NULL, NULL, vgs_encode, vgs_encoder_close,
    1, bxf_list, bxf_decode, bxf_encoded_size, bxf_encoder_open,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
