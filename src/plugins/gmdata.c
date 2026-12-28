/* gmdata.c - the GMDATA format plugin, version 1 (vgplugin.h): the game data of a Game Maker 5, 6, 7 or 8.1 game ("game.gmd",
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
 *   8.1  two u32s (F7000000 and 00140067 under the masks FF00FF00 and 00FF00FF), then at 8: KEY, CHECK, a u32, and the
 *        data. Not substituted but XOR-ed, as Game Maker 8.1's runner undoes it: the text "_MJD" + KEY in decimal +
 *        "#RWK" as UTF-16LE, its CRC-32 register after the bytes (no final inversion) is S2, S1 is CHECK; from offset
 *        20 + (S2 mod 256) + 6, every 4 bytes while they end at least 5 bytes before the file's end, S1 = (S1 & FFFF) *
 *        9069h + (S1 >> 16), S2 = (S2 & FFFF) * 4650h + (S2 >> 16) (32-bit), and the little-endian word XOR-ed with
 *        (S1 << 16) + (S2 & FFFF). CHECK is the CRC-32 register (the same way) of bytes 20 to the end once the XOR is
 *        off: decode checks it. The content is the whole file with the XOR off (its first 20 bytes and its last few
 *        never XOR-ed): no prefix.
 *   8.0  (Game Maker 8's game block, "game.gm8", a GM8DATA member) g1, g2, g1 filler u32s, a 256-byte TABLE (a
 *        permutation), g2 filler u32s, n, then n bytes to the end. Stored as the runner's encryption makes them from the
 *        plain bytes A: first for i = 0 to n - 1 the bytes at i and at max(0, i - TABLE[i mod 256]) swapped, then for
 *        i = 1 to n - 1, A[i] = TABLE[(A[i] + A[i - 1] + i) mod 256] (A[i - 1] already done). Decoding undoes them
 *        (both passes from the end down); the block is held in memory to do it (at most 512 MiB).
 * Everything before the substituted data (the header, the fillers, the seed) is the record's PREFIX, kept as it is.
 *
 * MEMBER: "data", the plain bytes: the file from the prefix's end on, the substitution off.
 *
 * RECORD: layout GMDATA/1 (never changes within this version): 8 bytes "VGGMD01\0", a byte: the version 5, 6, 7, 80
 * (the 8.0 block) or 81 (8.1), three zero bytes, u32 the seed (8.1: KEY), u64 the file's size, u64 the prefix's length (where the substituted data begins), then
 * the prefix's bytes. 32 + the prefix's length bytes in all.
 *
 * Recognised: one of the five layouts with its check passing (8.1: its two u32s and a first zlib stream at 40 that does
 * not inflate as it is; decode checks CHECK. 8.0: the table a permutation and n ending the block at the file's end), the counts s1 and s2 at most 2^20 each, the seed under
 * 2^31 (the runner's arithmetic is a signed 32-bit one), everything inside the file.
 */
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

static const char MAGIC[8] = { 'V', 'G', 'G', 'M', 'D', '0', '1', 0 };
#define REC_HEAD 32u
#define CHUNK (1u << 20)
#define FILLER_MAX (1u << 20)
#define GM5_MAGIC 1230500u
#define GM6_MAGIC 1230600u
#define GM_MAGIC 1234321u
#define BLOCK_MAX (512ull << 20)    /* 8.0: the block held in memory, at most */
#define CP80 65536u                 /* 8.0: the encoder's state kept every this many bytes */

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
    uint32_t seed;                 /* 8.1: KEY */
    uint32_t s2, check;            /* 8.1: S2's start, CHECK (S1's start) */
    uint64_t xor_at, xor_end;      /* 8.1: the XOR-ed words lie in [xor_at, xor_end) */
    unsigned char t80[256];        /* 8.0: TABLE */
    uint64_t size, start;
    unsigned char enc[256], dec[256];
} gmd;

/* the CRC-32 register (reflected, polynomial EDB88320h, from FFFFFFFFh, no final inversion) */
static uint32_t crc_reg(uint32_t r, const unsigned char *p, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        r ^= p[i];
        for (int k = 0; k < 8; ++k) r = (r >> 1) ^ (0xEDB88320u & (0u - (r & 1)));
    }
    return r;
}

/* 8.1: S2 from KEY, and where the XOR-ed words are */
static void gm81_setup(gmd *g)
{
    char t[32];
    unsigned char u[64];
    int n = snprintf(t, sizeof t, "_MJD%u#RWK", g->seed);
    for (int i = 0; i < n; ++i) { u[2 * i] = (unsigned char)t[i]; u[2 * i + 1] = 0; }
    g->s2 = crc_reg(0xFFFFFFFFu, u, (size_t)n * 2);
    uint64_t L = g->size - 20, i0 = (g->s2 & 255) + 6;
    g->xor_at = 20 + i0;
    g->xor_end = L >= 5 && i0 < L - 5 ? 20 + i0 + ((L - 5 - i0 + 3) / 4) * 4 : g->xor_at;
}

static void gm81_step(uint32_t *s1, uint32_t *s2, uint32_t *mask)
{
    *s1 = (*s1 & 0xFFFFu) * 0x9069u + (*s1 >> 16);
    *s2 = (*s2 & 0xFFFFu) * 0x4650u + (*s2 >> 16);
    *mask = (*s1 << 16) + (*s2 & 0xFFFFu);
}

/* XOR the words of [at, at+n) (at, n multiples of 4 from xor_at, inside the XOR-ed span) with the stream from s1, s2
 * as they stand before the word at `at` */
static void gm81_xor(uint32_t *s1, uint32_t *s2, unsigned char *p, size_t n)
{
    for (size_t i = 0; i + 4 <= n; i += 4) {
        uint32_t m;
        gm81_step(s1, s2, &m);
        p[i] ^= (unsigned char)m; p[i + 1] ^= (unsigned char)(m >> 8); p[i + 2] ^= (unsigned char)(m >> 16); p[i + 3] ^= (unsigned char)(m >> 24);
    }
}

static void make_table(gmd *g)
{
    if (g->ver == 81) { gm81_setup(g); return; }
    if (g->ver == 80) return;                                /* (TABLE is read from the file) */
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

/* the zlib stream at [at, at+n) inflates whole inside it */
static int zlib_whole(const vg_reader *c, uint64_t at, uint64_t n)
{
    if (at > c->size || n > c->size - at || n < 2 || n > (64u << 20)) return 0;
    unsigned char *in = malloc(65536), *out = malloc(65536);
    z_stream z;
    memset(&z, 0, sizeof z);
    int ok = 0, r = Z_OK;
    if (!in || !out || inflateInit(&z) != Z_OK) { free(in); free(out); return 0; }
    uint64_t pos = 0;
    while (r == Z_OK) {
        if (z.avail_in == 0) {
            if (pos >= n) break;
            size_t k = n - pos < 65536 ? (size_t)(n - pos) : 65536;
            if (rd(c, at + pos, in, k) != VG_OK) break;
            pos += k; z.next_in = in; z.avail_in = (uInt)k;
        }
        z.next_out = out; z.avail_out = 65536;
        r = inflate(&z, Z_NO_FLUSH);
        if (r == Z_BUF_ERROR && z.avail_in == 0 && pos < n) r = Z_OK;
    }
    ok = r == Z_STREAM_END;
    inflateEnd(&z);
    free(in); free(out);
    return ok;
}

/* 8.0: g1, g2, fillers, TABLE (a permutation), fillers, n, n bytes to the end */
static int read80(const vg_reader *c, gmd *g)
{
    unsigned char h[8], seen[256] = { 0 }, nb[4];
    if (rd(c, 0, h, 8) != VG_OK) return VG_ERR;
    uint64_t g1 = le32(h), g2 = le32(h + 4);
    if (g1 > FILLER_MAX || g2 > FILLER_MAX) return VG_ERR;
    uint64_t t = 8 + 4 * g1, nat = t + 256 + 4 * g2;
    if (nat + 4 > c->size || rd(c, t, g->t80, 256) != VG_OK || rd(c, nat, nb, 4) != VG_OK) return VG_ERR;
    for (int i = 0; i < 256; ++i) { if (seen[g->t80[i]]) return VG_ERR; seen[g->t80[i]] = 1; }
    if (le32(nb) != c->size - nat - 4 || le32(nb) == 0) return VG_ERR;
    g->ver = 80;
    g->seed = 0;
    g->start = nat + 4;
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
    if ((m & 0xFF00FF00u) == 0xF7000000u && (le32(h + 4) & 0x00FF00FFu) == 0x00140067u) {
        /* already plain (a GM8DATA file: its settings' zlib stream at 40 inflates as it is): not this plugin's */
        unsigned char zb[4];
        if (rd(c, 36, zb, 4) == VG_OK && zlib_whole(c, 40, le32(zb))) return VG_ERR;
        g->ver = 81;
        g->seed = le32(h + 8);
        g->check = le32(h + 12);
        g->start = 0;
        make_table(g);
        return VG_OK;
    }
    if (m == GM5_MAGIC) {
        uint64_t n = le32(h + 12);
        g->ver = 5; g->seed = le32(h + 4);
        if (n > 4096 || g->seed >= 0x80000000u) return VG_ERR;
        g->start = 16 + n;
        make_table(g);
        return plain32(c, g, g->start, &v) == VG_OK && v == GM_MAGIC ? VG_OK : VG_ERR;
    }
    if (m != GM6_MAGIC && read80(c, g) == VG_OK) return VG_OK;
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
    if (read_gmd(c, &g) != VG_OK) { seterr(err, errlen, "gmdata: not Game Maker 5, 6, 7 or 8 game data"); return VG_ERR; }
    vg_extent x = { 0, g.size - g.start };
    vg_member mm = { "data", x.n, VG_FILE, VG_IN_CONTENT, NULL, x.n ? 1 : 0, &x };
    int r = fn(user, &mm);
    return r == VG_STOP ? VG_OK : r;
}

/* 8.1: the content is the file with the XOR off; CHECK checked */
static int decode81(const vg_reader *c, const gmd *g, vg_writer *content, char *err, size_t errlen)
{
    unsigned char *b = malloc(CHUNK);
    if (!b) { seterr(err, errlen, "gmdata: out of memory"); return VG_ERR; }
    uint32_t s1 = g->check, s2 = g->s2, crc = 0xFFFFFFFFu;
    /* [0, xor_at), then the XOR-ed span in chunks (multiples of 4), then the rest */
    uint64_t at = 0;
    int rc = VG_ERR;
    while (at < g->size) {
        uint64_t lim = at < g->xor_at ? g->xor_at : at < g->xor_end ? g->xor_end : g->size;
        size_t k = lim - at < CHUNK ? (size_t)(lim - at) : CHUNK;
        if (rd(c, at, b, k) != VG_OK) { seterr(err, errlen, "gmdata: the data does not read"); goto done; }
        if (at >= g->xor_at && at < g->xor_end) gm81_xor(&s1, &s2, b, k);
        if (at + k > 20) crc = crc_reg(crc, b + (at < 20 ? 20 - at : 0), (size_t)(at + k - (at < 20 ? 20 : at)));
        if (content->write(content->ctx, b, k) != VG_OK) { seterr(err, errlen, "gmdata: the content does not write"); goto done; }
        at += k;
    }
    if (crc != g->check) { seterr(err, errlen, "gmdata: the 8.1 check does not match (key %u)", g->seed); goto done; }
    rc = VG_OK;
done:
    free(b);
    return rc;
}

/* 8.0's encryption of the n bytes d, in place (the runner's order) */
static void enc80(const unsigned char *t, unsigned char *d, uint64_t n)
{
    for (uint64_t i = 0; i < n; ++i) {
        uint64_t j = i >= t[i & 255] ? i - t[i & 255] : 0;
        unsigned char x = d[i]; d[i] = d[j]; d[j] = x;
    }
    for (uint64_t i = 1; i < n; ++i) d[i] = t[(unsigned char)(d[i] + d[i - 1] + (unsigned)(i & 255))];
}

static void dec80(const unsigned char *t, unsigned char *d, uint64_t n)
{
    unsigned char r[256];
    for (int i = 0; i < 256; ++i) r[t[i]] = (unsigned char)i;
    for (uint64_t i = n; i-- > 1;) d[i] = (unsigned char)(r[d[i]] - d[i - 1] - (unsigned)(i & 255));
    for (uint64_t i = n; i-- > 0;) {
        uint64_t j = i >= t[i & 255] ? i - t[i & 255] : 0;
        unsigned char x = d[i]; d[i] = d[j]; d[j] = x;
    }
}

/* 8.0: the block decrypted in memory, written, encrypted again and compared with the file */
static int decode80(const vg_reader *c, const gmd *g, vg_writer *content, char *err, size_t errlen)
{
    uint64_t n = g->size - g->start;
    if (n > BLOCK_MAX) { seterr(err, errlen, "gmdata: an 8.0 block of more than %llu bytes", (unsigned long long)BLOCK_MAX); return VG_ERR; }
    unsigned char *d = malloc((size_t)n), *b = malloc(CHUNK);
    int rc = VG_ERR;
    if (!d || !b) { seterr(err, errlen, "gmdata: out of memory"); goto done; }
    if (rd(c, g->start, d, (size_t)n) != VG_OK) { seterr(err, errlen, "gmdata: the block does not read"); goto done; }
    dec80(g->t80, d, n);
    if (content->write(content->ctx, d, (size_t)n) != VG_OK) { seterr(err, errlen, "gmdata: the content does not write"); goto done; }
    enc80(g->t80, d, n);
    for (uint64_t at = 0; at < n; at += CHUNK) {
        size_t k = n - at < CHUNK ? (size_t)(n - at) : CHUNK;
        if (rd(c, g->start + at, b, k) != VG_OK || memcmp(b, d + at, k) != 0) { seterr(err, errlen, "gmdata: the 8.0 block is not made again"); goto done; }
    }
    rc = VG_OK;
done:
    free(d); free(b);
    return rc;
}

static int gmdata_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    gmd g;
    if (read_gmd(c, &g) != VG_OK) { seterr(err, errlen, "gmdata: not Game Maker 5, 6, 7 or 8 game data"); return VG_ERR; }
    if (g.ver == 81) {
        unsigned char hd[REC_HEAD] = { 0 };
        memcpy(hd, MAGIC, 8);
        hd[8] = 81;
        put32(hd + 12, g.seed);
        put64(hd + 16, g.size);
        if (decode81(c, &g, content, err, errlen) != VG_OK) return VG_ERR;
        if (record->write(record->ctx, hd, REC_HEAD) != VG_OK) { seterr(err, errlen, "gmdata: the record does not write"); return VG_ERR; }
        return VG_OK;
    }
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
    if (g.ver == 80) { rc = decode80(c, &g, content, err, errlen); goto done; }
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

#define CP_WORDS 16384u   /* 8.1: the stream's state kept every this many words */
typedef struct enc {
    gmd g;
    const vg_reader *content, *record;
    uint32_t *cp;          /* 8.1: S1 and S2 before word i * CP_WORDS of the span */
    unsigned char *cp80;   /* 8.0: per CP80 bytes of the block, the state before that byte's step (a80) */
    uint64_t ncp80;
} enc;

/* 8.0's encryption as a stream (encode): the swaps run forward over the plain bytes; position i is final once step
 * i + 255 is done (a swap at step k reaches back 255 at most), so the state is the last 256 positions (by position mod
 * 256) and the last finished byte of the second pass */
typedef struct a80 {
    uint64_t i;              /* the next step */
    unsigned char w[256];    /* positions i - 256 .. i - 1 (by position mod 256), the swaps before i done */
    unsigned char last;      /* the second pass's byte at position i - 257 (when i >= 257) */
} a80;
#define A80_SIZE (8 + 256 + 1)

/* one step: the plain byte of position i in; the second pass's byte of position i - 255 out (*out), when there is one */
static int a80_step(a80 *a, const unsigned char *t, unsigned char p, unsigned char *out)
{
    uint64_t i = a->i;
    a->w[i & 255] = p;
    uint64_t j = i >= t[i & 255] ? i - t[i & 255] : 0;
    unsigned char x = a->w[i & 255]; a->w[i & 255] = a->w[j & 255]; a->w[j & 255] = x;
    a->i = i + 1;
    if (i < 255) return 0;
    uint64_t f = i - 255;                                    /* final now */
    unsigned char v = a->w[f & 255];
    *out = f == 0 ? v : t[(unsigned char)(v + a->last + (unsigned)(f & 255))];
    a->last = *out;
    return 1;
}

/* the positions still in flight at the end (n bytes in all): the second pass's bytes of positions max(0, n-255) .. n-1 */
static unsigned char a80_tail(a80 *a, const unsigned char *t, uint64_t f)
{
    unsigned char v = a->w[f & 255];
    unsigned char o = f == 0 ? v : t[(unsigned char)(v + a->last + (unsigned)(f & 255))];
    a->last = o;
    return o;
}

static void a80_save(const a80 *a, unsigned char *p) { put64(p, a->i); memcpy(p + 8, a->w, 256); p[264] = a->last; }
static void a80_load(a80 *a, const unsigned char *p) { a->i = le64(p); memcpy(a->w, p + 8, 256); a->last = p[264]; }

static int read_record(const vg_reader *content, const vg_reader *record, gmd *g, char *err, size_t errlen)
{
    unsigned char hd[REC_HEAD];
    memset(g, 0, sizeof *g);
    if (rd(record, 0, hd, REC_HEAD) != VG_OK || memcmp(hd, MAGIC, 8) != 0) { seterr(err, errlen, "gmdata: not a GMDATA/1 record"); return VG_ERR; }
    g->ver = hd[8];
    g->seed = le32(hd + 12);
    g->size = le64(hd + 16);
    g->start = le64(hd + 24);
    if ((g->ver != 5 && g->ver != 6 && g->ver != 7 && g->ver != 80 && g->ver != 81) || hd[9] || hd[10] || hd[11] ||
        (g->ver != 81 && g->seed >= 0x80000000u) || (g->ver == 81 && (g->start != 0 || g->size < 64)) ||
        g->start > g->size || record->size != REC_HEAD + g->start || content->size != g->size - g->start) {
        seterr(err, errlen, "gmdata: the record does not fit its content");
        return VG_ERR;
    }
    if (g->ver == 80) {                                       /* TABLE: in the prefix */
        unsigned char g1[4];
        if (g->start < 8 || rd(record, REC_HEAD, g1, 4) != VG_OK || (uint64_t)le32(g1) > FILLER_MAX ||
            8 + 4ull * le32(g1) + 256 > g->start || rd(record, REC_HEAD + 8 + 4ull * le32(g1), g->t80, 256) != VG_OK) {
            seterr(err, errlen, "gmdata: the 8.0 table does not read");
            return VG_ERR;
        }
    }
    if (g->ver == 81) {                                       /* CHECK: never XOR-ed, read from the content */
        unsigned char ck[4];
        if (rd(content, 12, ck, 4) != VG_OK) { seterr(err, errlen, "gmdata: the content does not read"); return VG_ERR; }
        g->check = le32(ck);
    }
    make_table(g);
    return VG_OK;
}

/* 8.0: block bytes [x, x+n) into o (the content's bytes already there are overwritten) */
static int encode80(enc *e, uint64_t x, unsigned char *o, size_t n, char *err, size_t errlen)
{
    uint64_t N = e->content->size, end = x + n;
    /* a state at step i gives final positions from i - 255 on: the latest checkpoint at or before x + 255 */
    uint64_t c = (x + 255 < N ? x + 255 : N) / CP80;
    a80 a;
    a80_load(&a, e->cp80 + c * A80_SIZE);
    unsigned char *b = malloc(CHUNK), out;
    if (!b) { seterr(err, errlen, "gmdata: out of memory"); return VG_ERR; }
    uint64_t f = a.i >= 255 ? a.i - 255 : 0;                /* the next final position */
    int rc = VG_OK;
    while (a.i < N && f < end) {
        uint64_t at = a.i;
        size_t k = N - at < CHUNK ? (size_t)(N - at) : CHUNK;
        if (rd(e->content, at, b, k) != VG_OK) { rc = VG_ERR; seterr(err, errlen, "gmdata: the content does not read"); break; }
        for (size_t q = 0; q < k && f < end; ++q)
            if (a80_step(&a, e->g.t80, b[q], &out)) { if (f >= x) o[f - x] = out; ++f; }
    }
    for (; rc == VG_OK && a.i == N && f < end; ++f) { out = a80_tail(&a, e->g.t80, f); if (f >= x) o[f - x] = out; }
    free(b);
    return rc;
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
    e->cp = NULL;
    e->cp80 = NULL;
    if (read_record(content, record, &e->g, err, errlen) != VG_OK) { free(e); return NULL; }
    if (e->g.ver == 80) {                                    /* one pass over the plain block: the state every CP80 steps */
        uint64_t n = content->size;
        e->ncp80 = n / CP80 + 1;
        e->cp80 = malloc((size_t)e->ncp80 * A80_SIZE);
        unsigned char *b = malloc(CHUNK), o;
        a80 a;
        memset(&a, 0, sizeof a);
        int ok = e->cp80 && b;
        for (uint64_t at = 0; ok && at < n; at += CHUNK) {
            size_t k = n - at < CHUNK ? (size_t)(n - at) : CHUNK;
            if (rd(content, at, b, k) != VG_OK) { ok = 0; break; }
            for (size_t q = 0; q < k; ++q) {
                if (a.i % CP80 == 0) a80_save(&a, e->cp80 + (a.i / CP80) * A80_SIZE);
                a80_step(&a, e->g.t80, b[q], &o);
            }
        }
        if (ok && n % CP80 == 0) a80_save(&a, e->cp80 + (n / CP80) * A80_SIZE);
        free(b);
        if (!ok) { free(e->cp80); free(e); seterr(err, errlen, "gmdata: the 8.0 block does not read (or out of memory)"); return NULL; }
    }
    e->content = content;
    e->record = record;
    if (e->g.ver == 81) {
        uint64_t words = (e->g.xor_end - e->g.xor_at) / 4, ncp = words / CP_WORDS + 1;
        e->cp = malloc(ncp * 2 * sizeof *e->cp);
        if (!e->cp) { free(e); seterr(err, errlen, "gmdata: out of memory"); return NULL; }
        uint32_t s1 = e->g.check, s2 = e->g.s2, m;
        for (uint64_t w = 0; w <= words; ++w) {
            if (w % CP_WORDS == 0) { e->cp[2 * (w / CP_WORDS)] = s1; e->cp[2 * (w / CP_WORDS) + 1] = s2; }
            if (w < words) gm81_step(&s1, &s2, &m);
        }
    }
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
    if (e->g.ver == 80) return encode80(e, at - e->g.start, o, n, err, errlen);
    if (e->g.ver != 81) { sub(&e->g, at, o, o, n); return VG_OK; }
    /* 8.1: XOR the words of the span that [at, at+n) touches */
    uint64_t lo = at > e->g.xor_at ? at : e->g.xor_at, hi = at + n < e->g.xor_end ? at + n : e->g.xor_end;
    if (lo >= hi) return VG_OK;
    uint64_t w = (lo - e->g.xor_at) / 4, wa = e->g.xor_at + 4 * w;
    uint32_t s1 = e->cp[2 * (w / CP_WORDS)], s2 = e->cp[2 * (w / CP_WORDS) + 1], m;
    for (uint64_t k = (w / CP_WORDS) * CP_WORDS; k < w; ++k) gm81_step(&s1, &s2, &m);
    for (; wa < hi; wa += 4) {
        gm81_step(&s1, &s2, &m);
        for (int b = 0; b < 4; ++b)
            if (wa + (uint64_t)b >= at && wa + (uint64_t)b < at + n) o[wa + (uint64_t)b - at] ^= (unsigned char)(m >> (8 * b));
    }
    return VG_OK;
}

static void gmdata_encoder_close(void *ep)
{
    enc *e = ep;
    if (e) { free(e->cp); free(e->cp80); }
    free(e);
}

const vg_plugin vg_plugin_gmdata = {
    VG_PLUGIN_ABI, "GMDATA", 1,
    "Game Maker 5, 6, 7 and 8.1 game data (a GMEXE game.gmd): the substitution or XOR by the key it carries taken off",
    gmdata_recognise, gmdata_list, gmdata_decode, gmdata_encoded_size, gmdata_encoder_open, gmdata_encode, gmdata_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
