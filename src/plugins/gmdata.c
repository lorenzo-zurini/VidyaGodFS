/* gmdata.c - the GMDATA format plugin, version 1 (vgplugin.h): the game data of a Game Maker 5, 6 or 7 game ("game.gmd",
 * a member of the GMEXE plugin), whose bytes the runner substitutes with a table made from a key (the SEED) that the
 * data itself carries. Decoding takes the substitution off; the content is the game's plain data (the "1234321" game
 * header, its settings, sprites, sounds, scripts, …: Game Maker's own data, kept as it is). It reads no side inputs.
 *
 * THE TABLE. 256 bytes, first the identity, then for i = 1 to 10000 the entries j and j + 1 swapped, j = 1 + ((i * a +
 * b) mod 254): Game Maker 6 and 7 take a = 6 + (seed mod 250) and b = seed div 250; Game Maker 5 takes a = seed, b = 0.
 * A plain byte p is stored as table[p] (5.x, 6.x), or as table[(p + i) mod 256] where i is the byte's offset in this
 * file (7.x). (Entry 0 is never swapped: j runs from 1 to 254.)
 *
 * THE LAYOUTS (little-endian u32s; found in Hero Core's gm5 and gm7 builds and in Barkley, Shut Up and Jam: Gaiden):
 *   5.x  1230500, the seed, a u32, n, n bytes of filler text; the substituted data from 16 + n to the end (it begins
 *        with the game header 1234321, which is how decode checks the seed).
 *   6.x  1230600, s1, s2, s1 filler u32s, the seed, s2 filler u32s, a few more filler bytes; the substituted data from
 *        the first place within 64 bytes after the s2 fillers whose u32 reads 1234321 once the substitution is off.
 *   7.x  s1, s2, s1 filler u32s, the seed, s2 filler u32s; the substituted data (with the offset added) from there to
 *        the end; decode checks that the u32 24 bytes in (the settings' version) reads 700 to 799.
 * Everything before the substituted data (the header, the fillers, the seed) is the record's PREFIX, kept as it is.
 *
 * MEMBER: "data", the plain bytes: the file from the prefix's end on, the substitution off.
 *
 * RECORD: layout GMDATA/1 (never changes within this version): 8 bytes "VGGMD01\0", a byte: the version 5, 6 or 7,
 * three zero bytes, u32 the seed, u64 the file's size, u64 the prefix's length (where the substituted data begins), then
 * the prefix's bytes. 32 + the prefix's length bytes in all.
 *
 * Recognised: one of the three layouts with its check passing, the counts s1 and s2 at most 2^20 each, the seed under
 * 2^31 (the runner's arithmetic is a signed 32-bit one), everything inside the file.
 */
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char MAGIC[8] = { 'V', 'G', 'G', 'M', 'D', '0', '1', 0 };
#define REC_HEAD 32u
#define CHUNK (1u << 20)
#define FILLER_MAX (1u << 20)
#define GM5_MAGIC 1230500u
#define GM6_MAGIC 1230600u
#define GM_MAGIC 1234321u

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t le64(const unsigned char *p) { return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32; }
static void put32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static void put64(unsigned char *p, uint64_t v) { put32(p, (uint32_t)v); put32(p + 4, (uint32_t)(v >> 32)); }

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

typedef struct gmd {
    int ver;
    uint32_t seed;
    uint64_t size, start;
    unsigned char enc[256], dec[256];
} gmd;

static void make_table(gmd *g)
{
    uint64_t a, b;
    if (g->ver == 5) { a = g->seed % 254; b = 0; }
    else { a = 6 + g->seed % 250; b = g->seed / 250; }
    for (int i = 0; i < 256; ++i) g->enc[i] = (unsigned char)i;
    for (uint64_t i = 1; i <= 10000; ++i) {
        uint64_t j = 1 + (i * a + b) % 254;
        unsigned char t = g->enc[j]; g->enc[j] = g->enc[j + 1]; g->enc[j + 1] = t;
    }
    for (int i = 0; i < 256; ++i) g->dec[g->enc[i]] = (unsigned char)i;
}

/* plain <-> stored, n bytes at file offset `at` (7.x adds the offset) */
static void unsub(const gmd *g, uint64_t at, const unsigned char *in, unsigned char *out, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        out[i] = (unsigned char)(g->dec[in[i]] - (g->ver == 7 ? (unsigned)((at + i) & 255) : 0u));
}
static void sub(const gmd *g, uint64_t at, const unsigned char *in, unsigned char *out, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        out[i] = g->enc[(unsigned char)(in[i] + (g->ver == 7 ? (unsigned)((at + i) & 255) : 0u))];
}

/* the plain u32 at file offset at */
static int plain32(const vg_reader *c, const gmd *g, uint64_t at, uint32_t *v)
{
    unsigned char b[4], p[4];
    if (rd(c, at, b, 4) != VG_OK) return VG_ERR;
    unsub(g, at, b, p, 4);
    *v = le32(p);
    return VG_OK;
}

static int u32at(const vg_reader *c, uint64_t at, uint32_t *v)
{
    unsigned char b[4];
    if (rd(c, at, b, 4) != VG_OK) return VG_ERR;
    *v = le32(b);
    return VG_OK;
}

static int read_gmd(const vg_reader *c, gmd *g)
{
    memset(g, 0, sizeof *g);
    g->size = c->size;
    unsigned char h[16];
    if (c->size < 64 || rd(c, 0, h, 16) != VG_OK) return VG_ERR;
    uint32_t m = le32(h), v;
    if (m == GM5_MAGIC) {
        uint64_t n = le32(h + 12);
        g->ver = 5; g->seed = le32(h + 4);
        if (n > 4096 || g->seed >= 0x80000000u) return VG_ERR;
        g->start = 16 + n;
        make_table(g);
        return plain32(c, g, g->start, &v) == VG_OK && v == GM_MAGIC ? VG_OK : VG_ERR;
    }
    int six = m == GM6_MAGIC;
    uint64_t s1 = le32(h + (six ? 4 : 0)), s2 = le32(h + (six ? 8 : 4)), base = six ? 3 : 2;
    uint32_t seed;
    if (s1 > FILLER_MAX || s2 > FILLER_MAX || (!six && (s1 == 0 || s2 == 0))) return VG_ERR;
    if (u32at(c, 4 * (base + s1), &seed) != VG_OK || seed >= 0x80000000u) return VG_ERR;
    g->seed = seed;
    uint64_t after = 4 * (base + 1 + s1 + s2);
    if (six) {
        g->ver = 6;
        make_table(g);
        for (uint64_t k = 0; k <= 64; ++k)
            if (plain32(c, g, after + k, &v) == VG_OK && v == GM_MAGIC) { g->start = after + k; return VG_OK; }
        return VG_ERR;
    }
    g->ver = 7;
    g->start = after;
    make_table(g);
    return plain32(c, g, after + 24, &v) == VG_OK && v >= 700 && v < 800 ? VG_OK : VG_ERR;
}

static int gmdata_recognise(const vg_reader *c)
{
    gmd g;
    return read_gmd(c, &g) == VG_OK;
}

static int gmdata_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    gmd g;
    if (read_gmd(c, &g) != VG_OK) { seterr(err, errlen, "gmdata: not Game Maker 5, 6 or 7 game data"); return VG_ERR; }
    vg_extent x = { 0, g.size - g.start };
    vg_member mm = { "data", x.n, VG_FILE, VG_IN_CONTENT, NULL, x.n ? 1 : 0, &x };
    int r = fn(user, &mm);
    return r == VG_STOP ? VG_OK : r;
}

static int gmdata_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    gmd g;
    if (read_gmd(c, &g) != VG_OK) { seterr(err, errlen, "gmdata: not Game Maker 5, 6 or 7 game data"); return VG_ERR; }
    unsigned char hd[REC_HEAD] = { 0 };
    memcpy(hd, MAGIC, 8);
    hd[8] = (unsigned char)g.ver;
    put32(hd + 12, g.seed);
    put64(hd + 16, g.size);
    put64(hd + 24, g.start);
    unsigned char *in = malloc(CHUNK), *out = malloc(CHUNK), *back = malloc(CHUNK);
    int rc = VG_ERR;
    if (!in || !out || !back) { seterr(err, errlen, "gmdata: out of memory"); goto done; }
    if (record->write(record->ctx, hd, REC_HEAD) != VG_OK) { seterr(err, errlen, "gmdata: the record does not write"); goto done; }
    for (uint64_t at = 0; at < g.start; at += CHUNK) {
        size_t k = g.start - at < CHUNK ? (size_t)(g.start - at) : CHUNK;
        if (rd(c, at, in, k) != VG_OK || record->write(record->ctx, in, k) != VG_OK) { seterr(err, errlen, "gmdata: the prefix does not copy"); goto done; }
    }
    for (uint64_t at = g.start; at < g.size; at += CHUNK) {
        size_t k = g.size - at < CHUNK ? (size_t)(g.size - at) : CHUNK;
        if (rd(c, at, in, k) != VG_OK) { seterr(err, errlen, "gmdata: the data does not read"); goto done; }
        unsub(&g, at, in, out, k);
        sub(&g, at, out, back, k);                          /* the check: made again, bit for bit */
        if (memcmp(back, in, k) != 0) { seterr(err, errlen, "gmdata: the substitution does not make the data again"); goto done; }
        if (content->write(content->ctx, out, k) != VG_OK) { seterr(err, errlen, "gmdata: the content does not write"); goto done; }
    }
    rc = VG_OK;
done:
    free(in); free(out); free(back);
    return rc;
}

typedef struct enc {
    gmd g;
    const vg_reader *content, *record;
} enc;

static int read_record(const vg_reader *content, const vg_reader *record, gmd *g, char *err, size_t errlen)
{
    unsigned char hd[REC_HEAD];
    memset(g, 0, sizeof *g);
    if (rd(record, 0, hd, REC_HEAD) != VG_OK || memcmp(hd, MAGIC, 8) != 0) { seterr(err, errlen, "gmdata: not a GMDATA/1 record"); return VG_ERR; }
    g->ver = hd[8];
    g->seed = le32(hd + 12);
    g->size = le64(hd + 16);
    g->start = le64(hd + 24);
    if ((g->ver != 5 && g->ver != 6 && g->ver != 7) || hd[9] || hd[10] || hd[11] || g->seed >= 0x80000000u ||
        g->start > g->size || record->size != REC_HEAD + g->start || content->size != g->size - g->start) {
        seterr(err, errlen, "gmdata: the record does not fit its content");
        return VG_ERR;
    }
    make_table(g);
    return VG_OK;
}

static uint64_t gmdata_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    gmd g;
    return read_record(content, record, &g, err, errlen) == VG_OK ? g.size : UINT64_MAX;
}

static void *gmdata_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    enc *e = malloc(sizeof *e);
    if (!e) { seterr(err, errlen, "gmdata: out of memory"); return NULL; }
    if (read_record(content, record, &e->g, err, errlen) != VG_OK) { free(e); return NULL; }
    e->content = content;
    e->record = record;
    return e;
}

static int gmdata_encode(void *ep, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    enc *e = ep;
    unsigned char *o = buf;
    if (at > e->g.size || n > e->g.size - at) { seterr(err, errlen, "gmdata: past the end"); return VG_ERR; }
    if (at < e->g.start) {
        size_t k = e->g.start - at < n ? (size_t)(e->g.start - at) : n;
        if (rd(e->record, REC_HEAD + at, o, k) != VG_OK) { seterr(err, errlen, "gmdata: the record does not read"); return VG_ERR; }
        o += k; at += k; n -= k;
    }
    if (n == 0) return VG_OK;
    if (rd(e->content, at - e->g.start, o, n) != VG_OK) { seterr(err, errlen, "gmdata: the content does not read"); return VG_ERR; }
    sub(&e->g, at, o, o, n);
    return VG_OK;
}

static void gmdata_encoder_close(void *e) { free(e); }

const vg_plugin vg_plugin_gmdata = {
    VG_PLUGIN_ABI, "GMDATA", 1,
    "Game Maker 5, 6 and 7 game data (a GMEXE game.gmd): the substitution by the key it carries taken off",
    gmdata_recognise, gmdata_list, gmdata_decode, gmdata_encoded_size, gmdata_encoder_open, gmdata_encode, gmdata_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
