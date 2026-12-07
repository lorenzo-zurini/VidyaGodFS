/* test_chd.c - the CHD plugin, version 1: CHDs made here the way chdman makes them (header, metadata after it, the hunks
 * in order, the Huffman-coded map at the end, written by a port of chd.cpp's compress_v5_map) round-trip bit for bit:
 * a CD of Mode 1 sectors (cdlz and cdzl hunks, a NONE hunk, sectors whose parity is broken), a CD of a Mode 2 track, an
 * audio track (its samples swapped) and a subcode track, a CD made by an older chdman (its parity stripped the old
 * way), LZMA at level 6's fast bytes, a hard-disk CHD of lzma, zlib and huff hunks with SELF hunks and a hunk deflated
 * at another level (kept as a fallback), an uncompressed CHD with absent hunks, and a CD whose padding holds bytes (kept
 * as exceptions). Members are the tracks' .bin bytes. Damaged CHDs (a hunk's byte, the map's CRC, the data's SHA-1) are
 * refused; random damage to CHDs and records never crashes, and a record whose group CRC lies is refused.
 *
 * FLAC hunks (cdfl in the mixed CD, flac in the hard disk, one little- and one big-endian) are libFLAC level 8's
 * frames as flacx.h makes them.
 *
 * Extra arguments are real CHDs to round-trip too (read whole into memory: small ones only).
 */
#include "psimple.h"

#include "cdecc.h"
#include "flacx.h"
#include "lzmaenc.h"
#include "mamehuff.h"

#include <zlib.h>

static const vg_plugin *P;

#define TAG(a, b, c, d) ((uint32_t)(a) << 24 | (uint32_t)(b) << 16 | (uint32_t)(c) << 8 | (uint32_t)(d))
#define C_ZLIB TAG('z', 'l', 'i', 'b')
#define C_LZMA TAG('l', 'z', 'm', 'a')
#define C_HUFF TAG('h', 'u', 'f', 'f')
#define C_CDZL TAG('c', 'd', 'z', 'l')
#define C_CDLZ TAG('c', 'd', 'l', 'z')
#define C_CDFL TAG('c', 'd', 'f', 'l')
#define C_FLAC TAG('f', 'l', 'a', 'c')
#define FRAME 2448u
#define SECTOR 2352u

/* ---- SHA-1 (for the header) ---------------------------------------------------------------------------------------- */

static uint32_t rol(uint32_t x, int k) { return (x << k) | (x >> (32 - k)); }
static void sha1_of(const uint8_t *p, size_t n, uint8_t out[20])
{
    uint32_t h[5] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u };
    size_t total = ((n + 8) / 64 + 1) * 64;
    uint8_t *m = calloc(total, 1);
    memcpy(m, p, n);
    m[n] = 0x80;
    for (int i = 0; i < 8; ++i) m[total - 1 - i] = (uint8_t)(((uint64_t)n * 8) >> (8 * i));
    for (size_t b = 0; b < total; b += 64) {
        uint32_t w[80], a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 16; ++i) w[i] = (uint32_t)m[b + 4 * i] << 24 | (uint32_t)m[b + 4 * i + 1] << 16 | (uint32_t)m[b + 4 * i + 2] << 8 | m[b + 4 * i + 3];
        for (int i = 16; i < 80; ++i) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        for (int i = 0; i < 80; ++i) {
            uint32_t f, k;
            if (i < 20) f = (bb & c) | (~bb & d), k = 0x5A827999u;
            else if (i < 40) f = bb ^ c ^ d, k = 0x6ED9EBA1u;
            else if (i < 60) f = (bb & c) | (bb & d) | (c & d), k = 0x8F1BBCDCu;
            else f = bb ^ c ^ d, k = 0xCA62C1D6u;
            const uint32_t t = rol(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rol(bb, 30); bb = a; a = t;
        }
        h[0] += a; h[1] += bb; h[2] += c; h[3] += d; h[4] += e;
    }
    for (int i = 0; i < 5; ++i) for (int j = 0; j < 4; ++j) out[4 * i + j] = (uint8_t)(h[i] >> (24 - 8 * j));
    free(m);
}

static uint16_t crc16(const uint8_t *p, size_t n)
{
    uint16_t c = 0xffff;
    for (size_t i = 0; i < n; ++i) {
        c ^= (uint16_t)(p[i] << 8);
        for (int k = 0; k < 8; ++k) c = (uint16_t)((c & 0x8000) ? (c << 1) ^ 0x1021 : c << 1);
    }
    return c;
}

/* ---- chdman's codecs, as this test makes them --------------------------------------------------------------------- */

static uint32_t lz_dict(uint32_t n)
{
    for (int i = 11; i <= 30; ++i) { if (n <= (2u << i)) return 2u << i; if (n <= (3u << i)) return 3u << i; }
    return 1u << 30;
}
static uint32_t t_zlib(const uint8_t *s, uint32_t n, uint8_t *d, int level)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    deflateInit2(&z, level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
    z.next_in = (Bytef *)s; z.avail_in = n; z.next_out = d; z.avail_out = n;
    const int r = deflate(&z, Z_FINISH);
    const uint32_t out = r == Z_STREAM_END && z.total_out < n ? (uint32_t)z.total_out : 0;
    deflateEnd(&z);
    return out;
}
static uint32_t t_lzma(const uint8_t *s, uint32_t n, uint8_t *d, int fb)
{
    uint8_t props[5];
    size_t out = n;
    return lzma_sdk920_encode(s, n, lz_dict(n), 3, 0, 2, fb, 1, 1, 4, 0, props, d, &out) ? 0 : (uint32_t)out;
}
typedef struct how { int fb, zlevel; unsigned flavour; } how;
static uint32_t t_cd(uint32_t tag, const uint8_t *raw, uint32_t hb, uint8_t *d, const how *w)
{
    const uint32_t frames = hb / FRAME, eb = (frames + 7) / 8, head = eb + 2;
    uint8_t *buf = malloc(hb);
    memset(d, 0, head);
    for (uint32_t f = 0; f < frames; ++f) {
        memcpy(buf + f * SECTOR, raw + f * FRAME, SECTOR);
        memcpy(buf + frames * SECTOR + f * 96, raw + f * FRAME + SECTOR, 96);
        if (cdecc_strippable(buf + f * SECTOR, w->flavour)) { d[f / 8] |= (uint8_t)(1u << (f % 8)); cdecc_strip(buf + f * SECTOR); }
    }
    uint32_t n = tag == C_CDLZ ? t_lzma(buf, frames * SECTOR, d + head, w->fb) : t_zlib(buf, frames * SECTOR, d + head, w->zlevel);
    uint32_t out = 0;
    if (n) {
        d[eb] = (uint8_t)(n >> 8); d[eb + 1] = (uint8_t)n;
        const uint32_t s = t_zlib(buf + frames * SECTOR, frames * 96, d + head + n, 9);
        if (s) out = head + n + s;
    }
    free(buf);
    return out;
}
/* libFLAC level 8 frames (flacx.h) of 16-bit stereo bytes, big- or little-endian */
static uint32_t t_frames(const uint8_t *s, uint32_t n, int be, uint32_t bs, uint8_t *d)
{
    const FlacStepCfg cfg = { 8, bs, -1, -1, 2, 16, 44100 };
    const uint32_t samples = n / 4;
    int32_t *pcm = malloc(sizeof(int32_t) * samples * 2);
    for (uint32_t i = 0; i < samples * 2; ++i) pcm[i] = be ? (int16_t)(s[2 * i] << 8 | s[2 * i + 1]) : (int16_t)(s[2 * i + 1] << 8 | s[2 * i]);
    uint32_t at = 0;
    for (uint32_t k = 0; k * bs < samples; ++k) {
        uint8_t *f = NULL;
        size_t fn = 0;
        const uint32_t m = samples - k * bs < bs ? samples - k * bs : bs;
        if (FlacStepFrame(&cfg, pcm + (size_t)k * bs * 2, m, k, &f, &fn)) { at = 0; break; }
        memcpy(d + at, f, fn);
        at += (uint32_t)fn;
        free(f);
    }
    free(pcm);
    return at;
}
static uint32_t t_encode(uint32_t tag, const uint8_t *raw, uint32_t hb, uint8_t *d, const how *w)
{
    if (tag == C_FLAC) {
        uint32_t bs = hb / 4;
        while (bs > 2048) bs /= 2;
        uint8_t *b = malloc(hb * 2);
        const uint32_t le = t_frames(raw, hb, 0, bs, d + 1), be = t_frames(raw, hb, 1, bs, b);
        uint32_t n = le <= be ? le : be;
        d[0] = 'L';
        if (be < le) { d[0] = 'B'; memcpy(d + 1, b, be); }
        free(b);
        return n && n + 1 < hb ? n + 1 : 0;
    }
    if (tag == C_CDFL) {
        const uint32_t frames = hb / FRAME, bn = frames * SECTOR;
        uint8_t *b = malloc(hb);
        for (uint32_t f = 0; f < frames; ++f) { memcpy(b + f * SECTOR, raw + f * FRAME, SECTOR); memcpy(b + bn + f * 96, raw + f * FRAME + SECTOR, 96); }
        uint32_t bs = bn / 4;
        while (bs > SECTOR) bs /= 2;
        uint32_t n = t_frames(b, bn, 1, bs, d), out = 0;
        if (n && n < hb) {
            z_stream z;
            memset(&z, 0, sizeof z);
            deflateInit2(&z, 9, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
            z.next_in = b + bn; z.avail_in = frames * 96; z.next_out = d + n; z.avail_out = hb - n;
            if (deflate(&z, Z_FINISH) == Z_STREAM_END && n + z.total_out < hb) out = n + (uint32_t)z.total_out;
            deflateEnd(&z);
        }
        free(b);
        return out;
    }
    if (tag == C_ZLIB) return t_zlib(raw, hb, d, w->zlevel);
    if (tag == C_LZMA) return t_lzma(raw, hb, d, w->fb);
    if (tag == C_HUFF) { size_t n = mh8_encode(raw, hb, d, hb); return n < hb ? (uint32_t)n : 0; }
    return t_cd(tag, raw, hb, d, w);
}

/* ---- a CHD writer -------------------------------------------------------------------------------------------------- */

enum { T_NONE = 4, T_SELF = 5 };
typedef struct spec {
    uint32_t hunkbytes, unitbytes, comp[4];
    const uint8_t *logical;          /* hunks * hunkbytes bytes (the tail past `logical_n` zero, or not: a test's choice) */
    uint64_t logical_n;
    int nmeta;
    uint32_t metatag[8];
    const char *meta[8];
    const int *types;                /* per hunk: a codec slot 0..3, T_NONE or T_SELF (refs[h]: the hunk it copies) */
    const uint32_t *refs;
    how w;
    int odd_hunk;                    /* a hunk made with zlib level 1 instead (-1: none) */
    int uncompressed;                /* map of hunk numbers; types[h] < 0: absent */
} spec;

static void be(ptest_buf *b, uint64_t v, int n) { for (int i = n - 1; i >= 0; --i) b_u8(b, (unsigned)(v >> (8 * i)) & 255); }
static void pbe(uint8_t *p, uint64_t v, int n) { for (int i = 0; i < n; ++i) p[i] = (uint8_t)(v >> (8 * (n - 1 - i))); }

/* chd.cpp's compress_v5_map over the raw map (12 bytes a hunk) */
static void write_map(ptest_buf *out, uint8_t *rawmap, uint32_t hunks)
{
    const uint16_t mapcrc = crc16(rawmap, (size_t)hunks * 12);
    uint8_t *rle = malloc(hunks * 3 + 8), *dst = rle;
    uint32_t histo[16] = { 0 };
    uint32_t max_self = 0, last_self = 0, max_complen = 0;
    uint8_t lastcomp = 0;
    int count = 0;
    for (uint32_t h = 0; h < hunks; ++h) {
        uint8_t cur = rawmap[h * 12];
        if (cur == 5) {
            const uint32_t ref = (uint32_t)(rawmap[h * 12 + 6] << 24 | rawmap[h * 12 + 7] << 16 | rawmap[h * 12 + 8] << 8 | rawmap[h * 12 + 9]);
            if (ref == last_self) cur = 9;
            else if (ref == last_self + 1) cur = 10;
            else if (ref > max_self) max_self = ref;
            last_self = ref;
        } else {
            const uint32_t len = (uint32_t)(rawmap[h * 12 + 1] << 16 | rawmap[h * 12 + 2] << 8 | rawmap[h * 12 + 3]);
            if (len > max_complen) max_complen = len;
        }
        if (cur == lastcomp) count++;
        if (cur != lastcomp || h == hunks - 1) {
            while (count) {
                if (count < 3) { histo[*dst++ = lastcomp]++; count--; }
                else if (count <= 3 + 15) { histo[*dst++ = 7]++; histo[*dst++ = (uint8_t)(count - 3)]++; count = 0; }
                else {
                    int t = count < 3 + 16 + 255 ? count : 3 + 16 + 255;
                    histo[*dst++ = 8]++; histo[*dst++ = (uint8_t)((t - 19) >> 4)]++; histo[*dst++ = (uint8_t)((t - 19) & 15)]++;
                    count -= t;
                }
            }
            if (cur != lastcomp) histo[*dst++ = lastcomp = cur]++;
        }
    }
    int lengthbits = 0, selfbits = 0;
    while (max_complen >> lengthbits) lengthbits++;
    while (max_self >> selfbits) selfbits++;
    mh_tree t = { .numcodes = 16, .maxbits = 8 };
    mh_from_histo(&t, histo);
    size_t cap = 64 + (size_t)hunks * 8;
    uint8_t *bits = calloc(cap, 1);
    mh_bitout b;
    mh_out_init(&b, bits, cap);
    mh_export_rle(&t, &b);
    for (uint8_t *s = rle; s < dst; ++s) mh_encode_one(&t, &b, *s);
    uint8_t *src = rle;
    lastcomp = 0;
    count = 0;
    uint64_t firstoffs = 0;
    for (uint32_t h = 0; h < hunks; ++h) {
        const uint8_t *r = rawmap + h * 12;
        const uint32_t len = (uint32_t)(r[1] << 16 | r[2] << 8 | r[3]);
        const uint64_t off = (uint64_t)r[4] << 40 | (uint64_t)r[5] << 32 | (uint64_t)r[6] << 24 | (uint64_t)r[7] << 16 | (uint64_t)r[8] << 8 | r[9];
        const uint16_t crc = (uint16_t)(r[10] << 8 | r[11]);
        if (count == 0) {
            const uint8_t v = *src++;
            if (v == 7) count = 2 + *src++;
            else if (v == 8) { count = 2 + 16 + (*src++ << 4); count += *src++; }
            else lastcomp = v;
        } else count--;
        switch (lastcomp) {
        case 0: case 1: case 2: case 3: mh_write(&b, len, lengthbits); mh_write(&b, crc, 16); if (!firstoffs) firstoffs = off; break;
        case 4: mh_write(&b, crc, 16); if (!firstoffs) firstoffs = off; break;
        case 5: mh_write(&b, (uint32_t)off, selfbits); break;
        default: break;
        }
    }
    const size_t n = mh_out_bytes(&b);
    be(out, n, 4); be(out, firstoffs, 6); be(out, mapcrc, 2);
    b_u8(out, (unsigned)lengthbits); b_u8(out, (unsigned)selfbits); b_u8(out, 0); b_u8(out, 0);
    b_put(out, bits, n);
    free(rle);
    free(bits);
}

static int forced_none;   /* hunks a spec wanted compressed that their codec could not shrink */

/* the CHD of a spec */
static ptest_buf make_chd(const spec *s)
{
    ptest_buf b = { 0 };
    const uint32_t hb = s->hunkbytes, hunks = (uint32_t)((s->logical_n + hb - 1) / hb);
    uint8_t h[124] = { 0 };
    memcpy(h, "MComprHD", 8);
    pbe(h + 8, 124, 4); pbe(h + 12, 5, 4);
    for (int i = 0; i < 4; ++i) pbe(h + 16 + 4 * i, s->comp[i], 4);
    pbe(h + 32, s->logical_n, 8);
    pbe(h + 48, s->nmeta ? 124 : 0, 8);
    pbe(h + 56, hb, 4); pbe(h + 60, s->unitbytes, 4);
    sha1_of(s->logical, (size_t)s->logical_n, h + 64);
    b_put(&b, h, 124);
    for (int i = 0; i < s->nmeta; ++i) {
        const size_t n = strlen(s->meta[i]) + 1;
        be(&b, s->metatag[i], 4); b_u8(&b, 1); be(&b, n, 3);
        be(&b, i + 1 < s->nmeta ? b.n + 8 + n : 0, 8);
        b_put(&b, s->meta[i], n);
    }
    uint8_t *raw = calloc((size_t)hunks * 12, 1), *comp = malloc(hb * 2 + 64);
    uint32_t *umap = calloc(hunks, 4);
    for (uint32_t k = 0; k < hunks; ++k) {
        const uint8_t *data = s->logical + (size_t)k * hb;
        int t = s->types[k];
        uint8_t *r = raw + k * 12;
        if (s->uncompressed) {
            if (t < 0) continue;
            while (b.n % hb) b_u8(&b, 0);
            umap[k] = (uint32_t)(b.n / hb);
            b_put(&b, data, hb);
            continue;
        }
        if (t == T_SELF) { r[0] = 5; pbe(r + 4, s->refs[k], 6); continue; }
        uint32_t n = 0;
        if (t <= 3) {
            how w = s->w;
            if ((int)k == s->odd_hunk) w.zlevel = 1;
            n = t_encode(s->comp[t], data, hb, comp, &w);
            if (!n) { t = T_NONE; forced_none++; }
        }
        if (t == T_NONE) { memcpy(comp, data, hb); n = hb; }
        r[0] = (uint8_t)t;
        pbe(r + 1, n, 3);
        pbe(r + 4, b.n, 6);
        pbe(r + 10, crc16(data, hb), 2);
        b_put(&b, comp, n);
    }
    const uint64_t mapoff = b.n;
    if (s->uncompressed) for (uint32_t k = 0; k < hunks; ++k) be(&b, umap[k], 4);
    else write_map(&b, raw, hunks);
    pbe(b.p + 40, mapoff, 8);
    free(raw); free(comp); free(umap);
    return b;
}

/* how many fallback hunks and exceptions a record keeps (from its index) */
static int gv(const uint8_t *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) { if (*i >= n) return -1; unsigned x = p[(*i)++]; *v |= (uint64_t)(x & 127) << s; if (!(x & 128)) return 0; }
    return -1;
}
typedef struct rstats { uint64_t fb, flavour, fallbacks, exceptions, exbytes, spans, index_at, groups_at; } rstats;
static rstats record_stats(const ptest_buf *r)
{
    rstats s;
    memset(&s, 0, sizeof s);
    if (r->n < 24) return s;
    const uint8_t *t = r->p + r->n - 24;
    uint64_t at = 0, n = 0, v, k;
    for (int i = 0; i < 8; ++i) { at |= (uint64_t)t[8 + i] << (8 * i); n |= (uint64_t)t[16 + i] << (8 * i); }
    const uint8_t *x = r->p + at;
    size_t i = 0;
    s.index_at = at;
    gv(x, n, &i, &v); gv(x, n, &i, &v); gv(x, n, &i, &s.fb); gv(x, n, &i, &s.flavour); gv(x, n, &i, &v); i += 4;
    gv(x, n, &i, &v); gv(x, n, &i, &s.spans);
    for (uint64_t j = 0; j < s.spans; ++j) { gv(x, n, &i, &v); gv(x, n, &i, &v); }
    gv(x, n, &i, &k);
    for (uint64_t j = 0; j < k; ++j) {
        uint64_t kind, key, len;
        gv(x, n, &i, &kind); gv(x, n, &i, &key); gv(x, n, &i, &len);
        if (kind == 0) s.fallbacks++; else { s.exceptions++; s.exbytes += len; }
    }
    gv(x, n, &i, &v);
    s.groups_at = at + i;
    return s;
}

/* ---- discs --------------------------------------------------------------------------------------------------------- */

static void bcd_msf(uint8_t *p, uint32_t lba)
{
    const uint32_t f = lba + 150, m = f / 4500, sec = f / 75 % 60, fr = f % 75;
    p[0] = (uint8_t)((m / 10) << 4 | m % 10); p[1] = (uint8_t)((sec / 10) << 4 | sec % 10); p[2] = (uint8_t)((fr / 10) << 4 | fr % 10);
}
static const char *WORDS = "the quick brown fox jumps over the lazy dog while the disc spins ";
static void text(uint8_t *p, size_t n, uint32_t seed) { for (size_t i = 0; i < n; ++i) p[i] = (uint8_t)WORDS[(i + seed * 7) % 66]; }

/* a Mode 1 sector at lba (2352 bytes), its parity right (broken when bad) */
static void mode1(uint8_t *s, uint32_t lba, int bad)
{
    memset(s, 0, SECTOR);
    memcpy(s, cdecc_sync, 12);
    bcd_msf(s + 12, lba);
    s[15] = 1;
    text(s + 16, 2048, lba);
    s[2064] = (uint8_t)lba; s[2065] = 0x5a; s[2066] = 0xa5; s[2067] = (uint8_t)(lba >> 8);
    cdecc_generate(s, CDECC_MODE2);
    if (bad) s[2100] ^= 0x40;
}
/* a Mode 2 Form 1 sector (parity computed with the header as zero) */
static void mode2f1(uint8_t *s, uint32_t lba)
{
    memset(s, 0, SECTOR);
    memcpy(s, cdecc_sync, 12);
    bcd_msf(s + 12, lba);
    s[15] = 2;
    const uint8_t sub[4] = { 0, 0, 0x08, 0 };
    memcpy(s + 16, sub, 4); memcpy(s + 20, sub, 4);
    text(s + 24, 2048, lba + 3);
    s[2072] = (uint8_t)lba; s[2073] = 1; s[2074] = 2; s[2075] = 3;
    cdecc_generate(s, CDECC_MODE2);
}

typedef struct cdtrack { const char *type; uint32_t frames; int sub; } cdtrack;
static int zero_first_hunk;   /* make_cd: the first 8 frames all zero (a hunk both LZMA settings code alike) */

/* a CD's logical data from its tracks: frames of 2448 bytes, each track padded to 4 frames; *bins gets each track's
 * .bin bytes (audio little-endian), *subs its subcode */
static uint8_t *make_cd(const cdtrack *t, int nt, uint32_t hb, uint64_t *logical_n, uint8_t **bins, size_t *binn, uint8_t **subs)
{
    uint64_t frames = 0;
    for (int i = 0; i < nt; ++i) frames += t[i].frames + (4 - t[i].frames % 4) % 4;
    *logical_n = frames * FRAME;
    const uint64_t hunks = (*logical_n + hb - 1) / hb;
    uint8_t *L = calloc((size_t)(hunks * hb), 1);
    uint64_t f = 0;
    for (int i = 0; i < nt; ++i) {
        const int audio = strcmp(t[i].type, "AUDIO") == 0, m2 = strcmp(t[i].type, "MODE2_RAW") == 0;
        bins[i] = malloc((size_t)t[i].frames * SECTOR);
        subs[i] = calloc((size_t)t[i].frames * 96, 1);
        binn[i] = (size_t)t[i].frames * SECTOR;
        for (uint32_t k = 0; k < t[i].frames; ++k, ++f) {
            uint8_t *fr = L + f * FRAME, *bin = bins[i] + (size_t)k * SECTOR;
            if (audio) {
                for (uint32_t j = 0; j < SECTOR; j += 2) { const int16_t v = (int16_t)(800 * ((j / 4 + k * 588) % 50) - 20000); bin[j] = (uint8_t)v; bin[j + 1] = (uint8_t)(v >> 8); }
                for (uint32_t j = 0; j < SECTOR; j += 2) { fr[j] = bin[j + 1]; fr[j + 1] = bin[j]; }
            } else {
                if (m2) mode2f1(fr, (uint32_t)f); else mode1(fr, (uint32_t)f, k % 7 == 5);
                memcpy(bin, fr, SECTOR);
            }
            if (t[i].sub) { for (int j = 0; j < 96; ++j) subs[i][(size_t)k * 96 + j] = (uint8_t)(j < 12 ? 0x80 | (k & 63) : (j * k) & 0x3f); memcpy(fr + SECTOR, subs[i] + (size_t)k * 96, 96); }
        }
        f += (4 - t[i].frames % 4) % 4;
    }
    if (zero_first_hunk) { memset(L, 0, 8 * FRAME); memset(bins[0], 0, 8 * SECTOR); }
    return L;
}

static char *cht2(int no, const cdtrack *t)
{
    char *s = malloc(160);
    snprintf(s, 160, "TRACK:%d TYPE:%s SUBTYPE:%s FRAMES:%u PREGAP:0 PGTYPE:MODE1 PGSUB:NONE POSTGAP:0", no, t->type, t->sub ? "RW" : "NONE", t->frames);
    return s;
}

/* a CD CHD round trip: the members are the tracks' .bin (and .sub) bytes; returns the record's stats */
static rstats cd_case(const char *label, const cdtrack *t, int nt, const how *w, const int *types_or_null, int pad_bytes, int expect_fallbacks)
{
    const uint32_t hb = 8 * FRAME;
    uint64_t ln = 0;
    uint8_t *bins[8], *subs[8];
    size_t binn[8];
    uint8_t *L = make_cd(t, nt, hb, &ln, bins, binn, subs);
    if (pad_bytes) {   /* bytes in the first track's padding frame and in a sector's subcode the track says NONE */
        uint64_t f = t[0].frames;
        L[f * FRAME + 100] = 0x42; L[f * FRAME + 101] = 0x43;
        L[3 * FRAME + SECTOR + 5] = 0x77;
    }
    const uint32_t hunks = (uint32_t)((ln + hb - 1) / hb);
    int *types = malloc(hunks * sizeof *types);
    for (uint32_t k = 0; k < hunks; ++k) types[k] = types_or_null ? types_or_null[k % 4] : (int)(k % 3 == 2 ? 1 : 0);
    char *meta[8];
    spec s = { .hunkbytes = hb, .unitbytes = FRAME, .comp = { C_CDLZ, C_CDZL, C_CDFL, 0 }, .logical = L, .logical_n = ln,
               .nmeta = nt, .types = types, .w = *w, .odd_hunk = -1 };
    for (int i = 0; i < nt; ++i) { meta[i] = cht2(i + 1, &t[i]); s.metatag[i] = TAG('C', 'H', 'T', '2'); s.meta[i] = meta[i]; }
    forced_none = 0;
    ptest_buf chd = make_chd(&s);
    if (!pad_bytes) CHECK(forced_none == 0);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, chd.p, chd.n) == 1);
    CHECK(ps_list(P, chd.p, chd.n, &l, err) == VG_OK);
    CHECK(l.order_ok);
    ptest_buf c, r;
    rstats st;
    memset(&st, 0, sizeof st);
    if (ps_round_trip(P, label, chd.p, chd.n, &c, &r, 60)) {
        st = record_stats(&r);
        for (int i = 0; i < nt; ++i) {
            char name[32];
            snprintf(name, sizeof name, "Track %02d.bin", i + 1);
            CHECK(ps_member_is(&l, name, c.p, bins[i], binn[i]));
            snprintf(name, sizeof name, "Track %02d.sub", i + 1);
            if (t[i].sub) CHECK(ps_member_is(&l, name, c.p, subs[i], (size_t)t[i].frames * 96));
            else CHECK(ps_find(&l, name) == NULL);
        }
        CHECK(l.n == (size_t)nt + (size_t)(t[0].sub + (nt > 1 ? t[1].sub : 0) + (nt > 2 ? t[2].sub : 0)));
        CHECK(st.fallbacks == (uint64_t)expect_fallbacks);
        if (!pad_bytes) CHECK(st.exceptions == 0);
        fprintf(stderr, "  %s: %zu bytes, record %zu (fallbacks %llu, exceptions %llu)\n", label, chd.n, r.n,
                (unsigned long long)st.fallbacks, (unsigned long long)st.exceptions);
        ps_hostile_record(P, &c, &r, chd.n, r.n, 60);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    for (int i = 0; i < nt; ++i) { free(bins[i]); free(subs[i]); free(meta[i]); }
    free(types); free(L); free(chd.p);
    return st;
}

static void cases_cd(void)
{
    const how chdman = { 64, 9, CDECC_MODE2 | CDECC_SYNC };
    fprintf(stderr, "a CD of Mode 1 sectors: cdlz, cdzl and a NONE hunk\n");
    const cdtrack m1[1] = { { "MODE1_RAW", 61, 0 } };
    const int ty[4] = { 0, 1, 0, T_NONE };
    rstats s = cd_case("mode 1", m1, 1, &chdman, ty, 0, 0);
    CHECK(s.fb == 64 && s.flavour == (CDECC_MODE2 | CDECC_SYNC));

    fprintf(stderr, "a CD of a Mode 2 track, an audio track and a track with subcode\n");
    const cdtrack mix[3] = { { "MODE2_RAW", 37, 0 }, { "AUDIO", 45, 0 }, { "MODE1_RAW", 22, 1 } };
    const int withfl[4] = { 0, 2, 1, 2 };     /* cdlz, cdfl, cdzl, cdfl in turn */
    cd_case("mixed", mix, 3, &chdman, withfl, 0, 0);

    fprintf(stderr, "a CD from an older chdman (parity checked with the header as it is, no sync check)\n");
    const how old = { 64, 9, 0 };
    /* (no padding frames: an all-zero frame verifies without the sync check, and a reader gives it the sync pattern
     * back, which its CRC refuses: such CHDs never read in MAME either) */
    const cdtrack mix4[2] = { { "MODE2_RAW", 36, 0 }, { "AUDIO", 44, 0 } };
    s = cd_case("old chdman", mix4, 2, &old, NULL, 0, 0);
    CHECK(s.flavour == 0);

    fprintf(stderr, "LZMA at level 6 (fast bytes 32)\n");
    const how l6 = { 32, 9, CDECC_MODE2 | CDECC_SYNC };
    s = cd_case("level 6", m1, 1, &l6, NULL, 0, 0);
    CHECK(s.fb == 32);
    fprintf(stderr, "LZMA at level 6, its first hunk zeros (which level 9 makes alike)\n");
    zero_first_hunk = 1;
    const int lz[4] = { 0, 0, 0, 0 };
    s = cd_case("level 6, zero hunk first", m1, 1, &l6, lz, 0, 0);
    zero_first_hunk = 0;
    CHECK(s.fb == 32);

    fprintf(stderr, "a CD whose padding and NONE subcode hold bytes\n");
    s = cd_case("padding", m1, 1, &chdman, NULL, 1, 0);
    CHECK(s.exceptions == 2 && s.exbytes == 3);   /* the two padding bytes are one stretch */

    fprintf(stderr, "a CD whose cdzl hunks were deflated at level 1 (kept as they are)\n");
    const how z1 = { 64, 1, CDECC_MODE2 | CDECC_SYNC };
    const int allz[4] = { 1, 1, 1, 1 };
    cd_case("zlib level 1", m1, 1, &z1, allz, 0, 8);
}

/* a hard-disk CHD: lzma, zlib, huff hunks, a NONE hunk, SELF hunks, a hunk deflated at another level */
static void case_hd(void)
{
    fprintf(stderr, "a hard-disk CHD: lzma, zlib, huff, NONE, SELF and a fallback hunk\n");
    const uint32_t hb = 4096, hunks = 14;
    const uint64_t ln = (uint64_t)hb * hunks - 1000;
    uint8_t *L = calloc((size_t)hb * hunks, 1);
    for (uint32_t k = 0; k < hunks; ++k) {
        text(L + (size_t)k * hb, hb, k);
        if (k % 4 == 3) for (uint32_t i = 0; i < hb; ++i) L[(size_t)k * hb + i] = (uint8_t)ps_rnd();   /* a hunk no codec shrinks */
    }
    memcpy(L + 9 * hb, L + 2 * hb, hb);       /* hunk 9 = hunk 2, 10 = 2 again, 11 = 3 */
    memcpy(L + 10 * hb, L + 2 * hb, hb);
    memcpy(L + 11 * hb, L + 3 * hb, hb);
    for (uint32_t i = 0; i < hb; i += 2) { const int16_t v = (int16_t)(9000 * ((i / 4) % 37) / 37 - 4000); L[13 * hb + i] = (uint8_t)v; L[13 * hb + i + 1] = (uint8_t)(v >> 8); }
    for (uint32_t i = 0; i < hb; i += 2) { const int16_t v = (int16_t)(7000 * ((i / 4) % 23) / 23 - 3000); L[12 * hb + i] = (uint8_t)(v >> 8); L[12 * hb + i + 1] = (uint8_t)v; }
    memset(L + ln, 0, (size_t)(hb * hunks - ln));
    const int types[14] = { 0, 1, 2, T_NONE, 0, 1, 2, T_NONE, 1, T_SELF, T_SELF, T_SELF, 3, 3 };
    const uint32_t refs[14] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 3, 0, 0 };
    spec s = { .hunkbytes = hb, .unitbytes = 512, .comp = { C_LZMA, C_ZLIB, C_HUFF, C_FLAC }, .logical = L, .logical_n = ln,
               .nmeta = 1, .metatag = { TAG('G', 'D', 'D', 'D') }, .meta = { "CYLS:7,HEADS:1,SECS:8,BPS:512" },
               .types = types, .refs = refs, .w = { 64, 9, 3 }, .odd_hunk = 5 };
    forced_none = 0;
    ptest_buf chd = make_chd(&s);
    CHECK(forced_none == 0);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, chd.p, chd.n, &l, err) == VG_OK);
    ptest_buf c, r;
    if (ps_round_trip(P, "hard disk", chd.p, chd.n, &c, &r, 60)) {
        CHECK(ps_member_is(&l, "disk.img", c.p, L, (size_t)ln));
        rstats st = record_stats(&r);
        CHECK(st.fallbacks == 1);
        fprintf(stderr, "  hard disk: %zu bytes, record %zu (fallbacks %llu)\n", chd.n, r.n, (unsigned long long)st.fallbacks);
        /* a record whose group CRC lies is refused, never wrong bytes */
        ptest_buf bad = { 0 };
        b_put(&bad, r.p, r.n);
        bad.p[st.groups_at] ^= 1;
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, bad.p, bad.n);
        void *e = P->encoder_open(&cr, &rr, err, sizeof err);
        unsigned char *o = malloc(chd.n);
        CHECK(e && P->encode(e, 0, o, chd.n, err, sizeof err) == VG_ERR);
        if (e) P->encoder_close(e);
        /* content one byte short: refused */
        cr = ptest_reader(&cm, c.p, c.n - 1);
        rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL);
        free(o); free(bad.p);
        ps_hostile_container(P, chd.p, chd.n, 600, 150);
        ps_hostile_container(P, chd.p, chd.n, chd.n, 150);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    /* damage: a hunk's byte, the map's CRC, the data's SHA-1 */
    ptest_buf x = { 0 };
    b_put(&x, chd.p, chd.n);
    x.p[124 + 16 + 30 + 40] ^= 0x10;          /* inside hunk 0 */
    CHECK(ps_decode(P, x.p, x.n, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    memcpy(x.p, chd.p, chd.n);
    const uint64_t mapoff = (uint64_t)chd.p[40] << 56 | (uint64_t)chd.p[41] << 48 | (uint64_t)chd.p[42] << 40 | (uint64_t)chd.p[43] << 32 |
                            (uint64_t)chd.p[44] << 24 | (uint64_t)chd.p[45] << 16 | (uint64_t)chd.p[46] << 8 | chd.p[47];
    x.p[mapoff + 10] ^= 1;
    CHECK(ps_decode(P, x.p, x.n, &c, &r, err) == VG_ERR);
    CHECK(strstr(err, "map") != NULL);
    free(c.p); free(r.p);
    memcpy(x.p, chd.p, chd.n);
    x.p[64] ^= 1;
    CHECK(ps_decode(P, x.p, x.n, &c, &r, err) == VG_ERR);
    CHECK(strstr(err, "SHA-1") != NULL);
    free(c.p); free(r.p);
    /* a parent, or a version 4 header: refused, the v4 one not even recognised */
    memcpy(x.p, chd.p, chd.n);
    x.p[110] = 1;
    CHECK(ps_decode(P, x.p, x.n, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    memcpy(x.p, chd.p, chd.n);
    x.p[15] = 4;
    CHECK(ps_recognise(P, x.p, x.n) == 0);
    free(x.p);
    free(chd.p);
    free(L);
}

/* an uncompressed CHD: a hunk number per hunk, 0 for an absent (zero) hunk */
static void case_uncompressed(void)
{
    fprintf(stderr, "an uncompressed CHD with absent hunks\n");
    const uint32_t hb = 2048, hunks = 9;
    uint8_t *L = calloc((size_t)hb * hunks, 1);
    for (uint32_t k = 0; k < hunks; ++k) if (k % 3) text(L + (size_t)k * hb, hb, k);
    const int types[9] = { -1, T_NONE, T_NONE, -1, T_NONE, T_NONE, -1, T_NONE, T_NONE };
    spec s = { .hunkbytes = hb, .unitbytes = 2048, .comp = { 0, 0, 0, 0 }, .logical = L, .logical_n = (uint64_t)hb * hunks,
               .nmeta = 1, .metatag = { TAG('D', 'V', 'D', ' ') }, .meta = { "" }, .types = types, .uncompressed = 1, .odd_hunk = -1 };
    ptest_buf chd = make_chd(&s);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, chd.p, chd.n, &l, err) == VG_OK);
    ptest_buf c, r;
    if (ps_round_trip(P, "uncompressed", chd.p, chd.n, &c, &r, 40)) {
        CHECK(ps_member_is(&l, "disc.iso", c.p, L, (size_t)hb * hunks));
        fprintf(stderr, "  uncompressed: %zu bytes, record %zu\n", chd.n, r.n);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    free(chd.p);
    free(L);
}

/* the Huffman coder against itself: random and skewed buffers survive its 8-bit coder */
static void case_huffman(void)
{
    fprintf(stderr, "MAME's 8-bit Huffman coder\n");
    for (int k = 0; k < 40; ++k) {
        const size_t n = 1 + (size_t)(ps_rnd() % 5000);
        uint8_t *a = malloc(n), *z = malloc(n + 600), *b = malloc(n);
        const unsigned spread = k % 4 == 0 ? 1 : k % 4 == 1 ? 3 : k % 4 == 2 ? 40 : 256;
        for (size_t i = 0; i < n; ++i) a[i] = (uint8_t)(ps_rnd() % spread * (k % 3 == 0 ? 1 : 7));
        const size_t m = mh8_encode(a, n, z, n + 600);
        CHECK(m > 0 && mh8_decode(z, m, b, n) == 0 && memcmp(a, b, n) == 0);
        free(a); free(z); free(b);
    }
}

static void real_chd(const char *path)
{
    size_t n = 0;
    unsigned char *a = ptest_slurp(path, &n);
    CHECK(a != NULL);
    if (!a) return;
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 20)) {
        rstats s = record_stats(&r);
        fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu, fallbacks %llu\n", path, n, c.n, r.n, (unsigned long long)s.fallbacks);
        free(c.p); free(r.p);
    }
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("CHD", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    case_huffman();
    cases_cd();
    case_hd();
    case_uncompressed();
    {
        uint8_t junk[300];
        for (int i = 0; i < 300; ++i) junk[i] = (uint8_t)ps_rnd();
        CHECK(ps_recognise(P, junk, sizeof junk) == 0);
    }
    for (int i = 1; i < argc; ++i) real_chd(argv[i]);
    return PTEST_DONE();
}
