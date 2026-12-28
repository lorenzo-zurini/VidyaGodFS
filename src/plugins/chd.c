/* chd.c - the CHD format plugin, version 1 (vgplugin.h): MAME's Compressed Hunks of Data, version 5, as chdman writes
 * them (a CD's CHD above all: the cue/bin of a disc, compressed). It reads no side inputs.
 *
 * THE FORMAT (MAME's src/lib/util/chd.cpp). A 124-byte header ("MComprHD", length 124, version 5, four codec tags, the
 * logical size, where the map and the first metadata entry are, the hunk and unit sizes, the SHA-1 of the logical data,
 * the SHA-1 of it and the metadata, a parent's SHA-1), METADATA entries (a tag, flags, a 24-bit length, the next entry's
 * offset, the data), the HUNKS' compressed bytes and the MAP. The logical data is cut into hunks of hunkbytes; the map
 * says of each hunk how it is kept: by codec 0..3 (the header's tags) at an offset with a length and the CRC-16 of its
 * data, stored as it is (NONE), the same as an earlier hunk (SELF), or taken from a parent CHD (PARENT). A compressed
 * CHD's map is Huffman-coded (mamehuff.h: an RLE tree, the types RLE'd, then each hunk's bit fields); an uncompressed
 * CHD's map is one 32-bit hunk number per hunk.
 *
 * A CD's CHD keeps FRAMES of 2448 bytes (a 2352-byte sector, then 96 bytes of subcode), each track padded to a multiple
 * of 4 frames, described by CHT2 metadata (CHTR before it, CHGD for a GD-ROM): per track its type (its sector size:
 * MODE1 2048, MODE1_RAW 2352, MODE2 2336, MODE2_FORM1 2048, MODE2_FORM2 2324, MODE2_FORM_MIX 2336, MODE2_RAW 2352,
 * AUDIO 2352, the data at the frame's start), its subcode type and its frame count. An audio track's samples are kept
 * big-endian (a .bin's are little-endian). The CD codecs (cdlz, cdzl, cdfl) take a hunk apart: its sectors, each one
 * whose P/Q parity verifies kept without its sync pattern and parity (a bit per frame says which; cdecc.h), compressed
 * with LZMA, deflate or FLAC, then its subcode compressed with deflate.
 *
 * CONTENT. For a CD (its CHT2/CHTR/CHGD tracks fill the logical size exactly, hunks of whole frames): every track's
 * sectors in turn, each sector's data bytes (its type's size; an audio track's samples swapped back to little-endian),
 * so a track is byte for byte the .bin the CHD was made from; then the subcode of every track whose subcode type is not
 * NONE, 96 bytes a frame. Anything else (DVD, hard disk, a CD whose tracks do not add up): the logical data as it is.
 * MEMBERS: "Track NN.bin" per CD track (".iso" for a track of 2048-byte sectors) and "Track NN.sub" for its subcode; or
 * one file, "disc.iso" (DVD metadata), "disk.img" (hard disk metadata) or "data.bin".
 *
 * RECORD. Every byte of the container that is not a hunk's compressed bytes (the header, the metadata, the map, any
 * gap) is kept as it is: SPANS, a few hundred bytes and the map. A hunk's bytes are made again: the codec's encoder over
 * the hunk's logical bytes, which come from the content, plus EXCEPTIONS (the record's copies of the few logical bytes
 * the content does not hold: a sector's bytes past its data, subcode a track declares NONE, track padding, the last
 * hunk's tail, when they are not zero). The encoders are this build's: the LZMA SDK 9.20's (lzmaenc.h) at chdman's
 * settings (lc 3, lp 0, pb 2, the dictionary its reduceSize gives, fast bytes 64 (level 9, chdman until MAME 0.2xx) or
 * 32 (level 6)), the system zlib at chdman's (level 9, raw, memLevel 8, default strategy; its known-answer check is in
 * the record), MAME's Huffman (mamehuff.h), and the CD codecs' parity stripping in one of four FLAVOURS (cdecc.h). The
 * settings are found by decode: every candidate that made every hunk so far stays (try_settings), the first one left
 * is recorded; a hunk no candidate left makes again is a FALLBACK: its compressed bytes in the record. The record keeps a CRC-32 of every group of 16 hunks' made bytes: an encoder gives no byte of a group it
 * has not made whole and checked.
 *
 * RECORD LAYOUT: the span bytes, then the blobs (fallback hunks' and exceptions' bytes) in the order decode met them,
 * then the INDEX (LEB128 varints): the container size, the hunk count, fast bytes, flavour, whether the zlib check is
 * there and its CRC (4 bytes), the group size, the number of spans and per span its offset and length (the bytes in
 * order from record offset 0), the number of blobs and per blob its kind (0 hunk, 1 exception), its hunk number (delta
 * from the last hunk blob's) or its logical offset (delta from the last exception's end), its length; the number of
 * groups and their CRCs (4 bytes each, little-endian). Then a 24-byte TRAILER: "VGCHDR01", the index's offset and length.
 * An encoder parses the header, metadata and map out of the spans with the same code list and decode use, and checks
 * that the spans are exactly what the hunks leave: a record cannot describe another container.
 *
 * DECODE reads each hunk, decodes it (refused unless its CRC-16 is the map's and, at the end, the logical data's SHA-1 is
 * the header's), encodes it again and compares (a difference makes it a fallback), writes its content, then the record.
 *
 * FLAC hunks (flac, cdfl) are made again by flacx.h's libFLAC 1.5.0 decisions at chdman's level 8: a chdman whose libFLAC
 * decided otherwise leaves them as fallbacks. A flac hunk is a byte-order letter ('L' or 'B', the smaller of the two
 * encodings, 'L' on a tie) and the frames; a cdfl hunk is the sectors as big-endian samples (no parity stripped, block
 * size 2352 samples or less), then the subcode deflated.
 *
 * Not read by version 1 (refused): CHD versions 1 to 4, a CHD with a parent (a PARENT hunk needs the parent as a side
 * input), and a hunk of the codecs zstd, cdzs or avhu (a header may name codecs no hunk uses: chdman's CD default is
 * cdlz, cdzl, cdfl; only the hunks' own codecs count). None of them is in the library.
 * Bounds: at most 8 M hunks of at most 4 MiB, a map of at most 256 MiB, 4096 metadata entries of at most 16 MiB each.
 */
#include "cdecc.h"
#include "flacx.h"
#include "lzmadec.h"
#include "lzmaenc.h"
#include "mamehuff.h"
#include "vgplugin.h"
#include "zfamily.h"

#include <zlib.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HDR 124u
#define MAX_HUNKS (8u << 20)
#define MAX_HUNKBYTES (4u << 20)
#define MAX_MAP (256u << 20)
#define MAX_META 4096u
#define MAX_META_LEN (16u << 20)
#define MAX_TRACKS 99u
#define FRAME 2448u
#define SECTOR 2352u
#define SUBCODE 96u
#define GROUP 16u
#define TRAILER 24u
#define MAX_INDEX (512ull << 20)
static const unsigned char TRAILER_MAGIC[8] = { 'V', 'G', 'C', 'H', 'D', 'R', '0', '1' };

#define TAG(a, b, c, d) ((uint32_t)(a) << 24 | (uint32_t)(b) << 16 | (uint32_t)(c) << 8 | (uint32_t)(d))
#define C_ZLIB TAG('z', 'l', 'i', 'b')
#define C_LZMA TAG('l', 'z', 'm', 'a')
#define C_HUFF TAG('h', 'u', 'f', 'f')
#define C_CDZL TAG('c', 'd', 'z', 'l')
#define C_CDLZ TAG('c', 'd', 'l', 'z')
#define C_CDFL TAG('c', 'd', 'f', 'l')
#define C_FLAC TAG('f', 'l', 'a', 'c')

/* hunk kinds (the map's, after its pseudo-types are resolved), plus ABSENT: an uncompressed CHD's hunk number 0 */
enum { H_CODEC0 = 0, H_NONE = 4, H_SELF = 5, H_PARENT = 6, H_ABSENT = 7 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint64_t be48(const uint8_t *p) { return (uint64_t)be32(p) << 16 | (uint64_t)p[4] << 8 | p[5]; }
static uint64_t be64(const uint8_t *p) { return (uint64_t)be32(p) << 32 | be32(p + 4); }
static void put_be16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put_be24(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 16); p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)v; }
static void put_be48(uint8_t *p, uint64_t v) { for (int i = 0; i < 6; ++i) p[i] = (uint8_t)(v >> (40 - 8 * i)); }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* ---- CRC-16 (CCITT, MAME's crc16_creator) and SHA-1 --------------------------------------------------------------- */

static const uint16_t crc16_table[256] = {
    0x0000, 0x1021, 0x2042, 0x3063, 0x4084, 0x50a5, 0x60c6, 0x70e7, 0x8108, 0x9129, 0xa14a, 0xb16b,
    0xc18c, 0xd1ad, 0xe1ce, 0xf1ef, 0x1231, 0x0210, 0x3273, 0x2252, 0x52b5, 0x4294, 0x72f7, 0x62d6,
    0x9339, 0x8318, 0xb37b, 0xa35a, 0xd3bd, 0xc39c, 0xf3ff, 0xe3de, 0x2462, 0x3443, 0x0420, 0x1401,
    0x64e6, 0x74c7, 0x44a4, 0x5485, 0xa56a, 0xb54b, 0x8528, 0x9509, 0xe5ee, 0xf5cf, 0xc5ac, 0xd58d,
    0x3653, 0x2672, 0x1611, 0x0630, 0x76d7, 0x66f6, 0x5695, 0x46b4, 0xb75b, 0xa77a, 0x9719, 0x8738,
    0xf7df, 0xe7fe, 0xd79d, 0xc7bc, 0x48c4, 0x58e5, 0x6886, 0x78a7, 0x0840, 0x1861, 0x2802, 0x3823,
    0xc9cc, 0xd9ed, 0xe98e, 0xf9af, 0x8948, 0x9969, 0xa90a, 0xb92b, 0x5af5, 0x4ad4, 0x7ab7, 0x6a96,
    0x1a71, 0x0a50, 0x3a33, 0x2a12, 0xdbfd, 0xcbdc, 0xfbbf, 0xeb9e, 0x9b79, 0x8b58, 0xbb3b, 0xab1a,
    0x6ca6, 0x7c87, 0x4ce4, 0x5cc5, 0x2c22, 0x3c03, 0x0c60, 0x1c41, 0xedae, 0xfd8f, 0xcdec, 0xddcd,
    0xad2a, 0xbd0b, 0x8d68, 0x9d49, 0x7e97, 0x6eb6, 0x5ed5, 0x4ef4, 0x3e13, 0x2e32, 0x1e51, 0x0e70,
    0xff9f, 0xefbe, 0xdfdd, 0xcffc, 0xbf1b, 0xaf3a, 0x9f59, 0x8f78, 0x9188, 0x81a9, 0xb1ca, 0xa1eb,
    0xd10c, 0xc12d, 0xf14e, 0xe16f, 0x1080, 0x00a1, 0x30c2, 0x20e3, 0x5004, 0x4025, 0x7046, 0x6067,
    0x83b9, 0x9398, 0xa3fb, 0xb3da, 0xc33d, 0xd31c, 0xe37f, 0xf35e, 0x02b1, 0x1290, 0x22f3, 0x32d2,
    0x4235, 0x5214, 0x6277, 0x7256, 0xb5ea, 0xa5cb, 0x95a8, 0x8589, 0xf56e, 0xe54f, 0xd52c, 0xc50d,
    0x34e2, 0x24c3, 0x14a0, 0x0481, 0x7466, 0x6447, 0x5424, 0x4405, 0xa7db, 0xb7fa, 0x8799, 0x97b8,
    0xe75f, 0xf77e, 0xc71d, 0xd73c, 0x26d3, 0x36f2, 0x0691, 0x16b0, 0x6657, 0x7676, 0x4615, 0x5634,
    0xd94c, 0xc96d, 0xf90e, 0xe92f, 0x99c8, 0x89e9, 0xb98a, 0xa9ab, 0x5844, 0x4865, 0x7806, 0x6827,
    0x18c0, 0x08e1, 0x3882, 0x28a3, 0xcb7d, 0xdb5c, 0xeb3f, 0xfb1e, 0x8bf9, 0x9bd8, 0xabbb, 0xbb9a,
    0x4a75, 0x5a54, 0x6a37, 0x7a16, 0x0af1, 0x1ad0, 0x2ab3, 0x3a92, 0xfd2e, 0xed0f, 0xdd6c, 0xcd4d,
    0xbdaa, 0xad8b, 0x9de8, 0x8dc9, 0x7c26, 0x6c07, 0x5c64, 0x4c45, 0x3ca2, 0x2c83, 0x1ce0, 0x0cc1,
    0xef1f, 0xff3e, 0xcf5d, 0xdf7c, 0xaf9b, 0xbfba, 0x8fd9, 0x9ff8, 0x6e17, 0x7e36, 0x4e55, 0x5e74,
    0x2e93, 0x3eb2, 0x0ed1, 0x1ef0,
};

static uint16_t crc16(const uint8_t *p, size_t n)
{
    uint16_t c = 0xffff;
    for (size_t i = 0; i < n; ++i) c = (uint16_t)((c << 8) ^ crc16_table[(c >> 8) ^ p[i]]);
    return c;
}

typedef struct sha1 { uint32_t h[5]; uint64_t n; uint8_t b[64]; uint32_t bn; } sha1;
static uint32_t rol(uint32_t x, int k) { return (x << k) | (x >> (32 - k)); }
static void sha1_block(sha1 *s, const uint8_t *p)
{
    uint32_t w[80], a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3], e = s->h[4];
    for (int i = 0; i < 16; ++i) w[i] = be32(p + 4 * i);
    for (int i = 16; i < 80; ++i) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    for (int i = 0; i < 80; ++i) {
        uint32_t f, k;
        if (i < 20) f = (b & c) | (~b & d), k = 0x5A827999u;
        else if (i < 40) f = b ^ c ^ d, k = 0x6ED9EBA1u;
        else if (i < 60) f = (b & c) | (b & d) | (c & d), k = 0x8F1BBCDCu;
        else f = b ^ c ^ d, k = 0xCA62C1D6u;
        const uint32_t t = rol(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rol(b, 30); b = a; a = t;
    }
    s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d; s->h[4] += e;
}
static void sha1_init(sha1 *s)
{
    static const uint32_t h0[5] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u };
    memcpy(s->h, h0, sizeof h0);
    s->n = 0;
    s->bn = 0;
}
static void sha1_update(sha1 *s, const uint8_t *p, size_t n)
{
    s->n += n;
    while (n && s->bn) { s->b[s->bn++] = *p++; --n; if (s->bn == 64) { sha1_block(s, s->b); s->bn = 0; } }
    while (n >= 64) { sha1_block(s, p); p += 64; n -= 64; }
    while (n) { s->b[s->bn++] = *p++; --n; }
}
static void sha1_final(sha1 *s, uint8_t out[20])
{
    const uint64_t bits = s->n * 8;
    const uint8_t one = 0x80, zero = 0;
    sha1_update(s, &one, 1);
    while (s->bn != 56) sha1_update(s, &zero, 1);
    uint8_t len[8];
    for (int i = 0; i < 8; ++i) len[i] = (uint8_t)(bits >> (56 - 8 * i));
    sha1_update(s, len, 8);
    for (int i = 0; i < 5; ++i) { out[4 * i] = (uint8_t)(s->h[i] >> 24); out[4 * i + 1] = (uint8_t)(s->h[i] >> 16); out[4 * i + 2] = (uint8_t)(s->h[i] >> 8); out[4 * i + 3] = (uint8_t)s->h[i]; }
}

/* ---- the container's structure ------------------------------------------------------------------------------------ */

typedef struct chunk { uint8_t type; uint32_t len; uint64_t off; uint16_t crc; } chunk;   /* a hunk's map entry */
typedef struct track { uint32_t datasize, frames, pad; uint8_t audio, sub; uint64_t first, content_at, sub_at; } track;
typedef struct span { uint64_t at, n; } span;

typedef struct chd {
    uint64_t size;                     /* the container's */
    uint32_t comp[4];
    uint64_t logical, mapoff, metaoff;
    uint32_t hunkbytes, unitbytes, hunks;
    uint8_t rawsha1[20], parentsha1[20];
    chunk *hunk;
    span map;                          /* the map's bytes in the container (its header with it) */
    span meta[MAX_META];
    uint32_t nmeta;
    uint32_t dvd, harddisk;            /* metadata seen */
    /* the layout */
    int cd;
    track trk[MAX_TRACKS];
    uint32_t ntracks;
    uint64_t content_size;
} chd;

static void chd_free(chd *c) { free(c->hunk); c->hunk = NULL; }

static int codec_known(uint32_t tag) { return tag == C_ZLIB || tag == C_LZMA || tag == C_HUFF || tag == C_FLAC || tag == C_CDZL || tag == C_CDLZ || tag == C_CDFL; }

static void tag_str(uint32_t t, char *s)
{
    for (int i = 0; i < 4; ++i) { const char ch = (char)(t >> (24 - 8 * i)); s[i] = (ch >= 32 && ch < 127) ? ch : '?'; }
    s[4] = 0;
}

/* a CD track's sector size from its type string, 0 when unknown */
static uint32_t track_datasize(const char *type, uint8_t *audio)
{
    static const struct { const char *name; uint32_t size; } t[] = {
        { "MODE1", 2048 }, { "MODE1/2048", 2048 }, { "MODE1_RAW", 2352 }, { "MODE1/2352", 2352 },
        { "MODE2", 2336 }, { "MODE2/2336", 2336 }, { "MODE2_FORM1", 2048 }, { "MODE2/2048", 2048 },
        { "MODE2_FORM2", 2324 }, { "MODE2/2324", 2324 }, { "MODE2_FORM_MIX", 2336 }, { "MODE2_RAW", 2352 },
        { "MODE2/2352", 2352 }, { "CDI/2352", 2352 }, { "AUDIO", 2352 },
    };
    *audio = strcmp(type, "AUDIO") == 0;
    for (size_t i = 0; i < sizeof t / sizeof t[0]; ++i) if (strcmp(type, t[i].name) == 0) return t[i].size;
    return 0;
}

/* "KEY:value" from a metadata string: the value's text (up to a space or the end) into v; 0 when the key is absent */
static int meta_field(const char *s, const char *key, char *v, size_t vn)
{
    const size_t kn = strlen(key);
    for (const char *p = s; *p; ++p) {
        if ((p == s || p[-1] == ' ') && strncmp(p, key, kn) == 0 && p[kn] == ':') {
            p += kn + 1;
            size_t i = 0;
            while (*p && *p != ' ' && i + 1 < vn) v[i++] = *p++;
            v[i] = 0;
            return 1;
        }
    }
    return 0;
}

static int meta_num(const char *s, const char *key, uint32_t *out)
{
    char v[32];
    if (!meta_field(s, key, v, sizeof v) || !v[0]) return 0;
    uint64_t x = 0;
    for (const char *p = v; *p; ++p) {
        if (*p < '0' || *p > '9') return 0;
        x = x * 10 + (uint64_t)(*p - '0');
        if (x > 0xFFFFFFFFull) return 0;
    }
    *out = (uint32_t)x;
    return 1;
}

/* the v5 compressed map (MAME's decompress_v5_map), checked against its CRC-16 */
static int read_cmap(const vg_reader *r, chd *c, char *err, size_t errlen)
{
    uint8_t h[16];
    if (rd(r, c->mapoff, h, 16)) { seterr(err, errlen, "CHD: the map's header does not read"); return VG_ERR; }
    const uint32_t mapbytes = be32(h);
    uint64_t cur = be48(h + 4);
    const uint16_t mapcrc = (uint16_t)(h[10] << 8 | h[11]);
    const int lengthbits = h[12], selfbits = h[13], parentbits = h[14];
    if (mapbytes > MAX_MAP || c->mapoff + 16 > c->size || mapbytes > c->size - c->mapoff - 16 || lengthbits > 32 ||
        selfbits > 32 || parentbits > 32) {
        seterr(err, errlen, "CHD: the map does not fit the file");
        return VG_ERR;
    }
    c->map.at = c->mapoff;
    c->map.n = 16u + mapbytes;
    uint8_t *m = malloc(mapbytes ? mapbytes : 1);
    uint8_t *raw = malloc((size_t)c->hunks * 12u);
    if (!m || !raw) { free(m); free(raw); seterr(err, errlen, "CHD: out of memory"); return VG_ERR; }
    int ok = rd(r, c->mapoff + 16, m, mapbytes) == VG_OK;
    mh_bitin b;
    mh_in_init(&b, m, mapbytes);
    mh_tree t = { .numcodes = 16, .maxbits = 8 };
    if (ok && mh_import_rle(&t, &b)) ok = 0;
    int last = 0, rep = 0;
    for (uint32_t i = 0; ok && i < c->hunks; ++i) {
        if (rep > 0) { c->hunk[i].type = (uint8_t)last; rep--; continue; }
        const int v = mh_decode_one(&t, &b);
        if (v < 0) { ok = 0; break; }
        if (v == 7) { c->hunk[i].type = (uint8_t)last; const int x = mh_decode_one(&t, &b); if (x < 0) ok = 0; rep = 2 + x; }
        else if (v == 8) {
            c->hunk[i].type = (uint8_t)last;
            const int x = mh_decode_one(&t, &b), y = mh_decode_one(&t, &b);
            if (x < 0 || y < 0) ok = 0;
            rep = 2 + 16 + (x << 4) + y;
        } else c->hunk[i].type = (uint8_t)(last = v);
    }
    uint64_t last_self = 0, last_parent = 0;
    for (uint32_t i = 0; ok && i < c->hunks; ++i) {
        chunk *e = &c->hunk[i];
        uint64_t off = cur;
        uint32_t len = 0;
        uint16_t crc = 0;
        switch (e->type) {
        case 0: case 1: case 2: case 3:
            len = mh_read(&b, lengthbits);
            cur += len;
            crc = (uint16_t)mh_read(&b, 16);
            break;
        case 4: len = c->hunkbytes; cur += len; crc = (uint16_t)mh_read(&b, 16); break;
        case 5: last_self = off = mh_read(&b, selfbits); break;
        case 6: last_parent = off = mh_read(&b, parentbits); break;
        case 10: last_self++; /* fall through */
        case 9: e->type = H_SELF; off = last_self; break;
        case 11: e->type = H_PARENT; last_parent = off = (uint64_t)i * c->hunkbytes / c->unitbytes; break;
        case 13: last_parent += c->hunkbytes / c->unitbytes; /* fall through */
        case 12: e->type = H_PARENT; off = last_parent; break;
        default: ok = 0; break;
        }
        e->off = off;
        e->len = len;
        e->crc = crc;
        uint8_t *q = raw + (size_t)i * 12u;
        q[0] = e->type;
        put_be24(q + 1, len);
        put_be48(q + 4, off);
        put_be16(q + 10, crc);
    }
    if (ok && (b.over || crc16(raw, (size_t)c->hunks * 12u) != mapcrc)) ok = 0;
    free(m);
    free(raw);
    if (!ok) { seterr(err, errlen, "CHD: the map does not decode"); return VG_ERR; }
    return VG_OK;
}

/* the v5 uncompressed map: a hunk number per hunk (0: absent, zeros) */
static int read_umap(const vg_reader *r, chd *c, char *err, size_t errlen)
{
    const uint64_t n = (uint64_t)c->hunks * 4u;
    if (c->mapoff > c->size || n > c->size - c->mapoff) { seterr(err, errlen, "CHD: the map does not fit the file"); return VG_ERR; }
    c->map.at = c->mapoff;
    c->map.n = n;
    uint8_t buf[4096];
    for (uint32_t i = 0; i < c->hunks; ++i) {
        if (i % 1024 == 0) {
            const uint32_t k = c->hunks - i < 1024 ? c->hunks - i : 1024;
            if (rd(r, c->mapoff + (uint64_t)i * 4u, buf, (size_t)k * 4u)) { seterr(err, errlen, "CHD: the map does not read"); return VG_ERR; }
        }
        const uint32_t v = be32(buf + (i % 1024) * 4u);
        chunk *e = &c->hunk[i];
        e->crc = 0;
        if (v == 0) { e->type = H_ABSENT; e->off = 0; e->len = 0; }
        else { e->type = H_NONE; e->off = (uint64_t)v * c->hunkbytes; e->len = c->hunkbytes; }
    }
    return VG_OK;
}

/* the CD layout from the tracks' metadata: 1 when it fills the logical size exactly */
static int cd_layout(chd *c, const char **tm, uint32_t ntm, uint32_t gdrom)
{
    if (!ntm || ntm > MAX_TRACKS || c->hunkbytes % FRAME) return 0;
    uint64_t frame = 0, at = 0;
    for (uint32_t i = 0; i < ntm; ++i) {
        const char *s = tm[i];
        uint32_t no = 0, frames = 0, pad = 0;
        char type[32], sub[32];
        if (!meta_num(s, "TRACK", &no) || no != i + 1 || !meta_num(s, "FRAMES", &frames) ||
            !meta_field(s, "TYPE", type, sizeof type) || !meta_field(s, "SUBTYPE", sub, sizeof sub))
            return 0;
        track *t = &c->trk[i];
        t->datasize = track_datasize(type, &t->audio);
        if (!t->datasize || frames > (1u << 22)) return 0;
        if (gdrom) { if (!meta_num(s, "PAD", &pad)) return 0; }
        else pad = (4u - frames % 4u) % 4u;
        if (pad > (1u << 22)) return 0;
        if (strcmp(sub, "NONE") == 0) t->sub = 0;
        else if (strcmp(sub, "RW") == 0 || strcmp(sub, "RW_RAW") == 0) t->sub = 1;
        else return 0;
        t->frames = frames;
        t->pad = pad;
        t->first = frame;
        t->content_at = at;
        frame += (uint64_t)frames + pad;
        at += (uint64_t)frames * t->datasize;
    }
    if (frame * FRAME != c->logical) return 0;
    for (uint32_t i = 0; i < ntm; ++i)
        if (c->trk[i].sub) { c->trk[i].sub_at = at; at += (uint64_t)c->trk[i].frames * SUBCODE; }
    c->ntracks = ntm;
    c->content_size = at;
    return 1;
}

/* everything list, decode and the encoder need from the header, the metadata and the map */
static int chd_parse(const vg_reader *r, chd *c, char *err, size_t errlen)
{
    memset(c, 0, sizeof *c);
    c->size = r->size;
    uint8_t h[HDR];
    if (rd(r, 0, h, HDR) || memcmp(h, "MComprHD", 8) != 0) { seterr(err, errlen, "CHD: no CHD header"); return VG_ERR; }
    if (be32(h + 12) != 5 || be32(h + 8) != HDR) { seterr(err, errlen, "CHD: version %u is not read by version 1 (only 5)", be32(h + 12)); return VG_ERR; }
    for (int i = 0; i < 4; ++i) c->comp[i] = be32(h + 16 + 4 * i);
    c->logical = be64(h + 32);
    c->mapoff = be64(h + 40);
    c->metaoff = be64(h + 48);
    c->hunkbytes = be32(h + 56);
    c->unitbytes = be32(h + 60);
    memcpy(c->rawsha1, h + 64, 20);
    memcpy(c->parentsha1, h + 104, 20);
    static const uint8_t zero[20];
    if (memcmp(c->parentsha1, zero, 20) != 0) { seterr(err, errlen, "CHD: it has a parent CHD (not read by version 1)"); return VG_ERR; }
    if (!c->hunkbytes || c->hunkbytes > MAX_HUNKBYTES || !c->unitbytes || c->hunkbytes % c->unitbytes) {
        seterr(err, errlen, "CHD: hunk size %u, unit size %u", c->hunkbytes, c->unitbytes);
        return VG_ERR;
    }
    const uint64_t hunks = (c->logical + c->hunkbytes - 1) / c->hunkbytes;
    if (hunks > MAX_HUNKS) { seterr(err, errlen, "CHD: %llu hunks (at most %u)", (unsigned long long)hunks, MAX_HUNKS); return VG_ERR; }
    c->hunks = (uint32_t)hunks;
    for (int i = 0; i < 4; ++i) {
        if (!c->comp[i]) { for (int j = i + 1; j < 4; ++j) if (c->comp[j]) { seterr(err, errlen, "CHD: a codec after an empty slot"); return VG_ERR; } break; }
    }
    /* metadata: the CD tracks, DVD and hard disk markers */
    char *texts = NULL;
    const char *tm[MAX_TRACKS];
    uint32_t ntm = 0, gdrom = 0, tracktags = 0, bad_tracks = 0;
    uint64_t m = c->metaoff;
    while (m) {
        if (c->nmeta == MAX_META) { free(texts); seterr(err, errlen, "CHD: more than %u metadata entries", MAX_META); return VG_ERR; }
        uint8_t mh[16];
        if (rd(r, m, mh, 16)) { free(texts); seterr(err, errlen, "CHD: a metadata entry does not read"); return VG_ERR; }
        const uint32_t tag = be32(mh), len = (uint32_t)mh[5] << 16 | (uint32_t)mh[6] << 8 | mh[7];
        const uint64_t next = be64(mh + 8);
        if (m + 16 > c->size || len > c->size - m - 16 || len > MAX_META_LEN) { free(texts); seterr(err, errlen, "CHD: a metadata entry runs past the file"); return VG_ERR; }
        c->meta[c->nmeta].at = m;
        c->meta[c->nmeta].n = 16u + len;
        c->nmeta++;
        if (tag == TAG('C', 'H', 'T', '2') || tag == TAG('C', 'H', 'T', 'R') || tag == TAG('C', 'H', 'G', 'D')) {
            tracktags |= tag == TAG('C', 'H', 'G', 'D') ? 2u : 1u;
            if (tag == TAG('C', 'H', 'G', 'D')) gdrom = 1;
            if (ntm < MAX_TRACKS && len < 256) {
                char *nt = realloc(texts, (size_t)(ntm + 1) * 256u);
                if (!nt) { free(texts); seterr(err, errlen, "CHD: out of memory"); return VG_ERR; }
                texts = nt;
                if (rd(r, m + 16, texts + (size_t)ntm * 256u, len)) { free(texts); seterr(err, errlen, "CHD: a metadata entry does not read"); return VG_ERR; }
                texts[(size_t)ntm * 256u + len] = 0;
                ntm++;
            } else bad_tracks = 1;
        } else if (tag == TAG('D', 'V', 'D', ' ')) c->dvd = 1;
        else if (tag == TAG('G', 'D', 'D', 'D')) c->harddisk = 1;
        m = next;
    }
    for (uint32_t i = 0; i < ntm; ++i) tm[i] = texts + (size_t)i * 256u;
    c->hunk = calloc(c->hunks ? c->hunks : 1, sizeof *c->hunk);
    if (!c->hunk) { free(texts); seterr(err, errlen, "CHD: out of memory"); return VG_ERR; }
    if (!bad_tracks && tracktags != 3) c->cd = cd_layout(c, tm, ntm, gdrom);
    free(texts);
    if (!c->cd) { c->ntracks = 0; c->content_size = c->logical; }
    /* the map */
    if (!c->mapoff) { chd_free(c); seterr(err, errlen, "CHD: no map (an unfinished CHD)"); return VG_ERR; }
    const int rc = c->comp[0] ? read_cmap(r, c, err, errlen) : read_umap(r, c, err, errlen);
    if (rc) { chd_free(c); return VG_ERR; }
    for (uint32_t i = 0; i < c->hunks; ++i) {
        chunk *e = &c->hunk[i];
        if (e->type <= 3 && !c->comp[e->type]) { chd_free(c); seterr(err, errlen, "CHD: hunk %u names an empty codec slot", i); return VG_ERR; }
        if (e->type <= 3 && !codec_known(c->comp[e->type])) {
            char s[5];
            tag_str(c->comp[e->type], s);
            chd_free(c);
            seterr(err, errlen, "CHD: hunk %u is codec '%s', which version 1 does not read", i, s);
            return VG_ERR;
        }
        if (e->type == H_PARENT) { chd_free(c); seterr(err, errlen, "CHD: hunk %u is its parent's (not read by version 1)", i); return VG_ERR; }
        if (e->type == H_SELF && e->off >= i) { chd_free(c); seterr(err, errlen, "CHD: hunk %u copies a later hunk", i); return VG_ERR; }
        if ((e->type <= 3 || e->type == H_NONE) && (e->off > c->size || e->len > c->size - e->off || e->len > c->hunkbytes || !e->len)) {
            chd_free(c);
            seterr(err, errlen, "CHD: hunk %u runs past the file", i);
            return VG_ERR;
        }
    }
    return VG_OK;
}

/* the hunks' byte ranges in container order; the spans are what they leave. 0, or -1 when two overlap, or one overlaps
 * the header, the metadata or the map */
typedef struct hrange { uint64_t at, n; uint32_t hunk; } hrange;
static int cmp_hrange(const void *a, const void *b)
{
    const hrange *x = a, *y = b;
    return x->at < y->at ? -1 : x->at > y->at ? 1 : 0;
}

static int layout_ranges(const chd *c, hrange **out, size_t *nout, span **spans, size_t *nspans)
{
    size_t n = 0;
    for (uint32_t i = 0; i < c->hunks; ++i) if (c->hunk[i].type <= 3 || c->hunk[i].type == H_NONE) n++;
    hrange *h = malloc((n ? n : 1) * sizeof *h);
    span *s = malloc((n + 2) * sizeof *s);
    if (!h || !s) { free(h); free(s); return -1; }
    size_t k = 0;
    for (uint32_t i = 0; i < c->hunks; ++i)
        if (c->hunk[i].type <= 3 || c->hunk[i].type == H_NONE) { h[k].at = c->hunk[i].off; h[k].n = c->hunk[i].len; h[k].hunk = i; k++; }
    qsort(h, n, sizeof *h, cmp_hrange);
    size_t ns = 0;
    uint64_t pos = 0;
    for (size_t i = 0; i < n; ++i) {
        if (h[i].at < pos || h[i].at < HDR) { free(h); free(s); return -1; }
        if (h[i].at > pos) { s[ns].at = pos; s[ns].n = h[i].at - pos; ns++; }
        pos = h[i].at + h[i].n;
    }
    if (pos < c->size) { s[ns].at = pos; s[ns].n = c->size - pos; ns++; }
    /* the header, the metadata and the map lie in spans */
    span need[MAX_META + 2];
    size_t nn = 0;
    need[nn].at = 0; need[nn].n = HDR; nn++;
    need[nn++] = c->map;
    for (uint32_t i = 0; i < c->nmeta; ++i) need[nn++] = c->meta[i];
    for (size_t i = 0; i < nn; ++i) {
        size_t lo = 0, hi = ns;
        while (lo < hi) { const size_t mid = (lo + hi) / 2; if (s[mid].at + s[mid].n <= need[i].at) lo = mid + 1; else hi = mid; }
        if (lo == ns || need[i].at < s[lo].at || need[i].at + need[i].n > s[lo].at + s[lo].n) { free(h); free(s); return -1; }
    }
    *out = h; *nout = n; *spans = s; *nspans = ns;
    return 0;
}

/* ---- members ------------------------------------------------------------------------------------------------------ */

static void track_name(const chd *c, uint32_t i, int sub, char *buf, size_t n)
{
    snprintf(buf, n, "Track %02u.%s", i + 1, sub ? "sub" : c->trk[i].datasize == 2048 ? "iso" : "bin");
}

static int chd_list(const vg_reader *r, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    chd c;
    if (chd_parse(r, &c, err, errlen)) return VG_ERR;
    int rc = VG_OK;
    if (!c.cd) {
        vg_extent x = { 0, c.logical };
        const char *name = c.dvd ? "disc.iso" : c.harddisk ? "disk.img" : "data.bin";
        vg_member m = { name, c.logical, VG_FILE, VG_IN_CONTENT, NULL, c.logical ? 1 : 0, &x };
        (void)fn(user, &m);
    } else {
        /* "Track NN.bin" < "Track NN.sub" < "Track NN+1...": path order is track order, .bin/.iso before .sub */
        for (uint32_t i = 0; i < c.ntracks; ++i) {
            char name[32];
            const track *t = &c.trk[i];
            vg_extent x = { t->content_at, (uint64_t)t->frames * t->datasize };
            track_name(&c, i, 0, name, sizeof name);
            vg_member m = { name, x.n, VG_FILE, VG_IN_CONTENT, NULL, x.n ? 1 : 0, &x };
            if (fn(user, &m) == VG_STOP) break;
            if (t->sub) {
                vg_extent y = { t->sub_at, (uint64_t)t->frames * SUBCODE };
                track_name(&c, i, 1, name, sizeof name);
                vg_member s = { name, y.n, VG_FILE, VG_IN_CONTENT, NULL, y.n ? 1 : 0, &y };
                if (fn(user, &s) == VG_STOP) break;
            }
        }
    }
    chd_free(&c);
    return rc;
}

static int chd_recognise(const vg_reader *r)
{
    uint8_t h[16];
    if (r->size < HDR || rd(r, 0, h, 16)) return 0;
    return memcmp(h, "MComprHD", 8) == 0 && be32(h + 8) == HDR && be32(h + 12) == 5;
}

/* ---- the codecs --------------------------------------------------------------------------------------------------- */

typedef struct settings { int fb; unsigned flavour; int kat_set; uint32_t kat; } settings;

typedef struct codec {
    z_stream zd, zi;   /* (FLAC frames need no state: each frame is made from its block alone) */
    int zd_ok, zi_ok;
    uint8_t *buf;                     /* a hunk's sectors then subcode, taken apart */
    uint8_t *tmp;
    int32_t *pcm;                     /* FLAC samples */
} codec;

static int codec_init(codec *k, uint32_t hunkbytes)
{
    memset(k, 0, sizeof *k);
    k->buf = malloc(hunkbytes);
    k->tmp = malloc((size_t)hunkbytes + 64);
    k->pcm = malloc(sizeof(int32_t) * ((size_t)hunkbytes / 2 + 2u * 65536u));
    if (!k->buf || !k->tmp || !k->pcm) return -1;
    if (deflateInit2(&k->zd, Z_BEST_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK) return -1;
    k->zd_ok = 1;
    if (inflateInit2(&k->zi, -MAX_WBITS) != Z_OK) return -1;
    k->zi_ok = 1;
    return 0;
}

static void codec_free(codec *k)
{
    if (k->zd_ok) deflateEnd(&k->zd);
    if (k->zi_ok) inflateEnd(&k->zi);
    free(k->buf);
    free(k->tmp);
    free(k->pcm);
    memset(k, 0, sizeof *k);
}

/* chdman's zlib compressor: one deflate(Z_FINISH) into srclen bytes; 0 when it does not fit */
static uint32_t z_enc_cap(codec *k, const uint8_t *src, uint32_t n, uint8_t *dst, uint32_t cap)
{
    if (deflateReset(&k->zd) != Z_OK) return 0;
    k->zd.next_in = (Bytef *)src;
    k->zd.avail_in = n;
    k->zd.next_out = dst;
    k->zd.avail_out = cap;
    const int zr = deflate(&k->zd, Z_FINISH);
    if (zr != Z_STREAM_END) return 0;
    return (uint32_t)k->zd.total_out;
}
static uint32_t z_enc(codec *k, const uint8_t *src, uint32_t n, uint8_t *dst)
{
    const uint32_t out = z_enc_cap(k, src, n, dst, n);
    return out < n ? out : 0;
}

/* ---- FLAC (flacx.h): chdman's flac_encoder is libFLAC at level 8, 2 channels of 16 bits at 44100 Hz, the block size
 * below, its metadata stripped: the frames alone, numbered from 0 in each hunk ---- */

/* chd_flac_compressor::blocksize (flac) and chd_cd_flac_compressor::blocksize (cdfl) */
static uint32_t flac_bs(uint32_t bytes) { uint32_t b = bytes / 4; while (b > 2048) b /= 2; return b; }
static uint32_t cdfl_bs(uint32_t bytes) { uint32_t b = bytes / 4; while (b > SECTOR) b /= 2; return b; }

/* the frames of n bytes of 16-bit stereo samples (big-endian when be) into dst[0, cap); their length, 0 when refused,
 * or cap + 1 when they do not fit (chdman's buffer: it then refuses the codec) */
static uint32_t flac_frames(const uint8_t *src, uint32_t n, int be, uint32_t bs, uint8_t *dst, uint32_t cap, int32_t *pcm)
{
    const FlacStepCfg cfg = { 8, bs, -1, -1, 2, 16, 44100 };
    const uint32_t samples = n / 4;
    for (uint32_t i = 0; i < samples * 2; ++i)
        pcm[i] = be ? (int16_t)(src[2 * i] << 8 | src[2 * i + 1]) : (int16_t)(src[2 * i + 1] << 8 | src[2 * i]);
    uint32_t at = 0;
    for (uint32_t k = 0; k * bs < samples; ++k) {
        const uint32_t m = samples - k * bs < bs ? samples - k * bs : bs;
        uint8_t *f = NULL;
        size_t fn = 0;
        if (FlacStepFrame(&cfg, pcm + (size_t)k * bs * 2, m, k, &f, &fn)) return 0;
        if (fn > cap - at) { free(f); return cap + 1; }
        memcpy(dst + at, f, fn);
        at += (uint32_t)fn;
        free(f);
    }
    return at;
}

/* the frames at src[0, n) to `samples` stereo samples, written as 16-bit bytes (big-endian when be); the bytes they
 * took, or 0 when they do not decode to exactly that */
static uint32_t flac_unframes(const uint8_t *src, uint32_t n, uint32_t samples, int be, uint8_t *dst, int32_t *pcm)
{
    uint32_t at = 0, got = 0;
    while (got < samples) {
        FlacxFrame f;
        if (flacx_decode_frame(src + at, n - at, 16, 44100, pcm, 2u * 65536u, &f) || f.channels != 2 || f.bps != 16 ||
            f.blocksize > samples - got)
            return 0;
        for (uint32_t i = 0; i < f.blocksize * 2; ++i) {
            const int32_t v = pcm[i];
            uint8_t *q = dst + 2 * ((size_t)got * 2 + i);
            if (be) { q[0] = (uint8_t)(v >> 8); q[1] = (uint8_t)v; }
            else { q[0] = (uint8_t)v; q[1] = (uint8_t)(v >> 8); }
        }
        got += f.blocksize;
        at += (uint32_t)f.bytes;
    }
    return at;
}

static int z_dec(codec *k, const uint8_t *src, uint32_t n, uint8_t *dst, uint32_t out)
{
    if (inflateReset(&k->zi) != Z_OK) return -1;
    k->zi.next_in = (Bytef *)src;
    k->zi.avail_in = n;
    k->zi.next_out = dst;
    k->zi.avail_out = out;
    const int zr = inflate(&k->zi, Z_FINISH);
    return (zr == Z_STREAM_END || zr == Z_OK || zr == Z_BUF_ERROR) && k->zi.total_out == out ? 0 : -1;
}

/* LzmaEncProps_Normalize's dictionary for a reduceSize of n (any level: chdman's levels reduce it) */
static uint32_t lz_dict(uint32_t n)
{
    for (int i = 11; i <= 30; ++i) {
        if (n <= (2u << i)) return 2u << i;
        if (n <= (3u << i)) return 3u << i;
    }
    return 1u << 30;
}

static uint32_t lz_enc(const uint8_t *src, uint32_t n, uint8_t *dst, int fb)
{
    uint8_t props[5];
    size_t out = n;
    if (lzma_sdk920_encode(src, n, lz_dict(n), 3, 0, 2, fb, 1, 1, 4, 0, props, dst, &out)) return 0;
    return (uint32_t)out;
}

static int lz_dec(const uint8_t *src, uint32_t n, uint8_t *dst, uint32_t out)
{
    const uint32_t d = lz_dict(out);
    const uint8_t props[5] = { 3 + 45 * 2, (uint8_t)d, (uint8_t)(d >> 8), (uint8_t)(d >> 16), (uint8_t)(d >> 24) };
    size_t got = 0, used = 0;
    int status = 0;
    if (lzma1_decode_mem(props, src, n, dst, out, LZ1_EXACT, &got, &used, &status)) return -1;
    return got == out && used == n ? 0 : -1;
}

/* a hunk's compressed bytes from its logical bytes (raw, hunkbytes of them) by codec tag; 0 when the codec cannot
 * (chdman then would not have chosen it) */
static uint32_t hunk_encode(codec *k, uint32_t tag, const uint8_t *raw, uint32_t hb, const settings *s, uint8_t *dst)
{
    if (tag == C_ZLIB) return z_enc(k, raw, hb, dst);
    if (tag == C_LZMA) return lz_enc(raw, hb, dst, s->fb);
    if (tag == C_HUFF) { const size_t n = mh8_encode(raw, hb, dst, hb); return n < hb ? (uint32_t)n : 0; }
    if (tag == C_FLAC) {
        /* both byte orders; the smaller (little-endian on a tie), after its order's letter */
        const uint32_t bs = flac_bs(hb);
        const uint32_t le = flac_frames(raw, hb, 0, bs, dst + 1, hb - 1, k->pcm);
        const uint32_t be = flac_frames(raw, hb, 1, bs, k->tmp, hb - 1, k->pcm);
        if (!le || !be) return 0;
        const uint32_t n = le < be ? le : be;
        if (n + 1 >= hb) return 0;
        dst[0] = 'L';
        if (n != le) { dst[0] = 'B'; memcpy(dst + 1, k->tmp, n); }
        return n + 1;
    }
    if (tag == C_CDFL) {
        /* the sectors as big-endian samples (no parity stripped), then the subcode deflated after them */
        const uint32_t frames = hb / FRAME, bn = frames * SECTOR;
        for (uint32_t f = 0; f < frames; ++f) {
            memcpy(k->buf + (size_t)f * SECTOR, raw + (size_t)f * FRAME, SECTOR);
            memcpy(k->buf + (size_t)bn + (size_t)f * SUBCODE, raw + (size_t)f * FRAME + SECTOR, SUBCODE);
        }
        const uint32_t n = flac_frames(k->buf, bn, 1, cdfl_bs(bn), dst, hb, k->pcm);
        if (!n || n >= hb) return 0;
        const uint32_t sn = z_enc_cap(k, k->buf + bn, frames * SUBCODE, dst + n, hb - n);
        if (!sn || n + sn >= hb) return 0;
        return n + sn;
    }
    /* the CD codecs */
    const uint32_t frames = hb / FRAME, cb = hb < 65536 ? 2 : 3, eb = (frames + 7) / 8, head = eb + cb;
    memset(dst, 0, head);
    for (uint32_t f = 0; f < frames; ++f) {
        uint8_t *sec = k->buf + (size_t)f * SECTOR;
        memcpy(sec, raw + (size_t)f * FRAME, SECTOR);
        memcpy(k->buf + (size_t)frames * SECTOR + (size_t)f * SUBCODE, raw + (size_t)f * FRAME + SECTOR, SUBCODE);
        if (cdecc_strippable(sec, s->flavour)) { dst[f / 8] |= (uint8_t)(1u << (f % 8)); cdecc_strip(sec); }
    }
    const uint32_t bn = frames * SECTOR;
    uint32_t n = tag == C_CDLZ ? lz_enc(k->buf, bn, dst + head, s->fb) : z_enc(k, k->buf, bn, dst + head);
    if (!n || n >= hb) return 0;
    if (cb > 2) put_be24(dst + eb, n);
    else put_be16(dst + eb, n);
    const uint32_t sn = z_enc(k, k->buf + bn, frames * SUBCODE, dst + head + n);
    if (!sn) return 0;
    return head + n + sn;
}

/* its logical bytes from its compressed bytes; the ECC is given back the flavour's way (MODE2 or not) */
static int hunk_decode(codec *k, uint32_t tag, const uint8_t *src, uint32_t n, uint32_t hb, unsigned restore, uint8_t *raw)
{
    if (tag == C_ZLIB) return z_dec(k, src, n, raw, hb);
    if (tag == C_LZMA) return lz_dec(src, n, raw, hb);
    if (tag == C_HUFF) return mh8_decode(src, n, raw, hb);
    if (tag == C_FLAC) {
        if (n < 1 || (src[0] != 'L' && src[0] != 'B')) return -1;
        return flac_unframes(src + 1, n - 1, hb / 4, src[0] == 'B', raw, k->pcm) ? 0 : -1;
    }
    if (tag == C_CDFL) {
        const uint32_t frames = hb / FRAME, bn = frames * SECTOR;
        const uint32_t used = flac_unframes(src, n, bn / 4, 1, k->buf, k->pcm);
        if (!used || z_dec(k, src + used, n - used, k->buf + bn, frames * SUBCODE)) return -1;
        for (uint32_t f = 0; f < frames; ++f) {
            memcpy(raw + (size_t)f * FRAME, k->buf + (size_t)f * SECTOR, SECTOR);
            memcpy(raw + (size_t)f * FRAME + SECTOR, k->buf + (size_t)bn + (size_t)f * SUBCODE, SUBCODE);
        }
        return 0;
    }
    const uint32_t frames = hb / FRAME, cb = hb < 65536 ? 2 : 3, eb = (frames + 7) / 8, head = eb + cb;
    if (n < head) return -1;
    const uint32_t bn = cb > 2 ? (uint32_t)src[eb] << 16 | (uint32_t)src[eb + 1] << 8 | src[eb + 2] : (uint32_t)src[eb] << 8 | src[eb + 1];
    if (bn > n - head) return -1;
    const int r1 = tag == C_CDLZ ? lz_dec(src + head, bn, k->buf, frames * SECTOR) : z_dec(k, src + head, bn, k->buf, frames * SECTOR);
    if (r1 || z_dec(k, src + head + bn, n - head - bn, k->buf + (size_t)frames * SECTOR, frames * SUBCODE)) return -1;
    for (uint32_t f = 0; f < frames; ++f) {
        uint8_t *sec = raw + (size_t)f * FRAME;
        memcpy(sec, k->buf + (size_t)f * SECTOR, SECTOR);
        memcpy(sec + SECTOR, k->buf + (size_t)frames * SECTOR + (size_t)f * SUBCODE, SUBCODE);
        if (src[f / 8] & (1u << (f % 8))) cdecc_restore(sec, restore);
    }
    return 0;
}

static int tag_is_cd(uint32_t tag) { return tag == C_CDZL || tag == C_CDLZ; }
static int tag_uses_zlib(uint32_t tag) { return tag == C_ZLIB || tag == C_CDZL || tag == C_CDLZ || tag == C_CDFL; }

static const vgz_setting CHDMAN_ZLIB = { 9, 15, 8, 0, VGZ_FINISH, 0, 0, 0, VGZ_ENGINE_ZLIB };

/* ---- varints ------------------------------------------------------------------------------------------------------ */

typedef struct obuf { uint8_t *p; size_t n, cap; int bad; } obuf;
static void ob_put(obuf *o, const void *p, size_t n)
{
    if (o->bad) return;
    if (o->n + n > o->cap) {
        size_t c = o->cap ? o->cap * 2 : 4096;
        while (c < o->n + n) c *= 2;
        uint8_t *q = realloc(o->p, c);
        if (!q) { o->bad = 1; return; }
        o->p = q;
        o->cap = c;
    }
    memcpy(o->p + o->n, p, n);
    o->n += n;
}
static void ob_v(obuf *o, uint64_t v)
{
    uint8_t b[10];
    size_t n = 0;
    do { b[n] = (uint8_t)(v & 0x7f); v >>= 7; if (v) b[n] |= 0x80; n++; } while (v);
    ob_put(o, b, n);
}
static void ob_u32(obuf *o, uint32_t v) { uint8_t b[4] = { (uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24) }; ob_put(o, b, 4); }

typedef struct ibuf { const uint8_t *p; size_t n, at; int bad; } ibuf;
static uint64_t ib_v(ibuf *b)
{
    uint64_t v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (b->at >= b->n) { b->bad = 1; return 0; }
        const uint8_t x = b->p[b->at++];
        v |= (uint64_t)(x & 0x7f) << s;
        if (!(x & 0x80)) return v;
    }
    b->bad = 1;
    return 0;
}
static uint32_t ib_u32(ibuf *b)
{
    if (b->n - b->at < 4 || b->at > b->n) { b->bad = 1; return 0; }
    const uint8_t *p = b->p + b->at;
    b->at += 4;
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* ---- the logical data and the content ----------------------------------------------------------------------------- */

/* where frame f's sector lies: its track (or ntracks: padding or past the end) and its frame within it */
static uint32_t frame_track(const chd *c, uint64_t f, uint64_t *fit)
{
    for (uint32_t i = 0; i < c->ntracks; ++i) {
        const track *t = &c->trk[i];
        if (f >= t->first && f < t->first + t->frames) { *fit = f - t->first; return i; }
        if (f >= t->first && f < t->first + t->frames + t->pad) return c->ntracks;
    }
    return c->ntracks;
}

static void swap16(uint8_t *p, size_t n) { for (size_t i = 0; i + 1 < n; i += 2) { const uint8_t x = p[i]; p[i] = p[i + 1]; p[i + 1] = x; } }

/* An exception: logical bytes the content does not hold, kept in the record. */
typedef struct exc { uint64_t at, n, rec; } exc;

/* exceptions of a run of bytes: the nonzero stretches of p[0, n) at logical offset base (zero runs under 16 bytes are
 * taken in), appended to the record and the list */
typedef struct exlist { exc *e; size_t n, cap; } exlist;

/* ---- decode ------------------------------------------------------------------------------------------------------- */

typedef struct blob { uint8_t kind; uint64_t key, n; } blob;   /* kind 0: a fallback hunk (key: its number); 1: an exception (key: logical offset) */

typedef struct dstate {
    const vg_reader *r;
    vg_writer *content, *record;
    chd *c;
    codec k;
    settings s;
    uint32_t mask;                      /* the settings not ruled out (try_settings) */
    uint64_t rec_at;
    blob *blobs;
    size_t nblobs, capblobs;
    uint32_t *gcrc;
    uint8_t *sub;                       /* the subcode of the tracks that keep it, written after the sectors */
    uint64_t sub_base;                  /* its place in the content */
    uint64_t content_at;
    char *err;
    size_t errlen;
    uint64_t fallbacks, made;
} dstate;

static int add_blob(dstate *d, uint8_t kind, uint64_t key, const uint8_t *p, uint64_t n)
{
    if (d->nblobs == d->capblobs) {
        const size_t c = d->capblobs ? d->capblobs * 2 : 256;
        blob *b = realloc(d->blobs, c * sizeof *b);
        if (!b) return VG_ERR;
        d->blobs = b;
        d->capblobs = c;
    }
    d->blobs[d->nblobs].kind = kind;
    d->blobs[d->nblobs].key = key;
    d->blobs[d->nblobs].n = n;
    d->nblobs++;
    if (n && d->record->write(d->record->ctx, p, (size_t)n)) return VG_ERR;
    d->rec_at += n;
    return VG_OK;
}

/* the bytes p[0, n) at logical offset at, which the content does not hold: their nonzero stretches as exceptions */
static int keep_extra(dstate *d, uint64_t at, const uint8_t *p, size_t n)
{
    size_t i = 0;
    while (i < n) {
        while (i < n && !p[i]) i++;
        if (i == n) break;
        size_t j = i, zeros = 0;
        while (j < n && zeros < 16) { if (p[j]) zeros = 0; else zeros++; j++; }
        const size_t end = j - zeros;
        if (add_blob(d, 1, at + i, p + i, end - i)) return VG_ERR;
        i = j;
    }
    return VG_OK;
}

static int put_content(dstate *d, const uint8_t *p, size_t n)
{
    if (n && d->content->write(d->content->ctx, p, n)) return VG_ERR;
    d->content_at += n;
    return VG_OK;
}

/* a hunk's logical bytes into the content (and its other bytes into exceptions) */
static int scatter(dstate *d, uint32_t h, uint8_t *raw)
{
    chd *c = d->c;
    const uint64_t base = (uint64_t)h * c->hunkbytes;
    const uint64_t valid = c->logical - base < c->hunkbytes ? c->logical - base : c->hunkbytes;
    if (!c->cd) {
        if (put_content(d, raw, (size_t)valid)) return VG_ERR;
    } else {
        const uint32_t frames = (uint32_t)(valid / FRAME);
        for (uint32_t f = 0; f < frames; ++f) {
            uint8_t *fr = raw + (size_t)f * FRAME;
            const uint64_t at = base + (uint64_t)f * FRAME;
            uint64_t fit = 0;
            const uint32_t ti = frame_track(c, at / FRAME, &fit);
            if (ti == c->ntracks) { if (keep_extra(d, at, fr, FRAME)) return VG_ERR; continue; }
            const track *t = &c->trk[ti];
            if (t->audio) swap16(fr, t->datasize);
            if (put_content(d, fr, t->datasize)) return VG_ERR;
            if (t->audio) swap16(fr, t->datasize);
            if (t->datasize < SECTOR && keep_extra(d, at + t->datasize, fr + t->datasize, SECTOR - t->datasize)) return VG_ERR;
            if (t->sub) memcpy(d->sub + (size_t)(t->sub_at - d->sub_base) + (size_t)fit * SUBCODE, fr + SECTOR, SUBCODE);
            else if (keep_extra(d, at + SECTOR, fr + SECTOR, SUBCODE)) return VG_ERR;
        }
    }
    if (valid < c->hunkbytes && keep_extra(d, base + valid, raw + valid, (size_t)(c->hunkbytes - valid))) return VG_ERR;
    return VG_OK;
}

static uint32_t hunk_tag(const chd *c, const chunk *e) { return e->type <= 3 ? c->comp[e->type] : 0; }

/* a hunk's logical bytes from the container (a SELF hunk: the one it copies) */
static int read_raw(dstate *d, uint32_t h, uint8_t *comp, uint8_t *raw, int depth)
{
    chd *c = d->c;
    const chunk *e = &c->hunk[h];
    if (e->type == H_ABSENT) { memset(raw, 0, c->hunkbytes); return VG_OK; }
    if (e->type == H_SELF) {
        if (depth > 8) { seterr(d->err, d->errlen, "CHD: hunk %u: SELF copies chain too long", h); return VG_ERR; }
        return read_raw(d, (uint32_t)e->off, comp, raw, depth + 1);
    }
    if (rd(d->r, e->off, comp, e->len)) { seterr(d->err, d->errlen, "CHD: hunk %u does not read", h); return VG_ERR; }
    if (e->type == H_NONE) { memcpy(raw, comp, c->hunkbytes); }
    else {
        const uint32_t tag = hunk_tag(c, e);
        int okd = hunk_decode(&d->k, tag, comp, e->len, c->hunkbytes, CDECC_MODE2, raw) == 0;
        if (okd && c->comp[0] && crc16(raw, c->hunkbytes) != e->crc && tag_is_cd(tag))
            okd = hunk_decode(&d->k, tag, comp, e->len, c->hunkbytes, 0, raw) == 0;
        if (!okd) { seterr(d->err, d->errlen, "CHD: hunk %u does not decode", h); return VG_ERR; }
    }
    if (c->comp[0] && e->type != H_ABSENT && crc16(raw, c->hunkbytes) != e->crc) {
        seterr(d->err, d->errlen, "CHD: hunk %u's CRC-16 is not the map's", h);
        return VG_ERR;
    }
    return VG_OK;
}

/* The settings decode has not ruled out: bit fi * 4 + fl for fast bytes FBS[fi] and parity flavour FLAVOURS[fl]. A hunk
 * is made with each candidate left (once per distinct way it can come out: fast bytes count only for LZMA, the flavour
 * only through which sectors it strips); those that make it stay; a hunk none makes is a fallback and rules none out.
 * The record keeps the first one left. */
static const int FBS[2] = { 64, 32 };
static const unsigned FLAVOURS[4] = { CDECC_MODE2 | CDECC_SYNC, 0, CDECC_MODE2, CDECC_SYNC };

static int try_settings(dstate *d, uint32_t tag, const uint8_t *raw, const uint8_t *comp, uint32_t len, uint8_t *out)
{
    const int use_fb = tag == C_LZMA || tag == C_CDLZ, use_fl = tag_is_cd(tag);
    const uint32_t frames = d->c->hunkbytes / FRAME;
    uint8_t strip[4][(MAX_HUNKBYTES / FRAME + 7) / 8];
    int same_as[4] = { 0, 1, 2, 3 };
    if (use_fl) {
        memset(strip, 0, sizeof strip);
        for (int fl = 0; fl < 4; ++fl) {
            for (uint32_t f = 0; f < frames; ++f)
                if (cdecc_strippable(raw + (size_t)f * FRAME, FLAVOURS[fl])) strip[fl][f / 8] |= (uint8_t)(1u << (f % 8));
            for (int q = 0; q < fl; ++q) if (memcmp(strip[q], strip[fl], (frames + 7) / 8) == 0) { same_as[fl] = same_as[q]; break; }
        }
    }
    int result[8];                                   /* per combo: -1 not tried, 0 differs, 1 made */
    uint32_t made = 0;
    for (int c = 0; c < 8; ++c) {
        result[c] = -1;
        if (!(d->mask >> c & 1)) continue;
        const int fi = c / 4, fl = c % 4;
        /* the combo whose result this one shares: the same fast bytes where they count, the same stripping */
        const int key = (use_fb ? fi : 0) * 4 + (use_fl ? same_as[fl] : 0);
        for (int q = 0; q < c && result[c] < 0; ++q) {
            const int kq = (use_fb ? q / 4 : 0) * 4 + (use_fl ? same_as[q % 4] : 0);
            if (kq == key && result[q] >= 0) result[c] = result[q];
        }
        if (result[c] < 0) {
            settings s = d->s;
            s.fb = FBS[fi];
            s.flavour = FLAVOURS[fl];
            const uint32_t n = hunk_encode(&d->k, tag, raw, d->c->hunkbytes, &s, out);
            result[c] = n == len && memcmp(out, comp, len) == 0;
        }
        if (result[c]) made |= 1u << c;
    }
    if (made) d->mask = made;
    return made != 0;
}

static int write_index(dstate *d, const span *spans, size_t nspans, uint64_t index_at)
{
    chd *c = d->c;
    obuf o = { 0 };
    ob_v(&o, c->size);
    ob_v(&o, c->hunks);
    ob_v(&o, (uint64_t)d->s.fb);
    ob_v(&o, d->s.flavour);
    ob_v(&o, (uint64_t)d->s.kat_set);
    ob_u32(&o, d->s.kat);
    ob_v(&o, GROUP);
    ob_v(&o, nspans);
    for (size_t i = 0; i < nspans; ++i) { ob_v(&o, spans[i].at); ob_v(&o, spans[i].n); }
    ob_v(&o, d->nblobs);
    uint64_t lasth = 0, laste = 0;
    for (size_t i = 0; i < d->nblobs; ++i) {
        const blob *b = &d->blobs[i];
        ob_v(&o, b->kind);
        if (b->kind == 0) { ob_v(&o, b->key - lasth); lasth = b->key; }
        else { ob_v(&o, b->key - laste); laste = b->key + b->n; }
        ob_v(&o, b->n);
    }
    const uint32_t groups = (c->hunks + GROUP - 1) / GROUP;
    ob_v(&o, groups);
    for (uint32_t g = 0; g < groups; ++g) ob_u32(&o, d->gcrc[g]);
    if (o.bad) { free(o.p); seterr(d->err, d->errlen, "CHD: out of memory"); return VG_ERR; }
    uint8_t t[TRAILER];
    memcpy(t, TRAILER_MAGIC, 8);
    for (int i = 0; i < 8; ++i) { t[8 + i] = (uint8_t)(index_at >> (8 * i)); t[16 + i] = (uint8_t)((uint64_t)o.n >> (8 * i)); }
    const int rc = (o.n && d->record->write(d->record->ctx, o.p, o.n)) || d->record->write(d->record->ctx, t, TRAILER) ? VG_ERR : VG_OK;
    free(o.p);
    if (rc) seterr(d->err, d->errlen, "CHD: the record does not write");
    return rc;
}

static int chd_decode(const vg_reader *r, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    chd c;
    if (chd_parse(r, &c, err, errlen)) return VG_ERR;
    dstate d;
    memset(&d, 0, sizeof d);
    d.r = r; d.content = content; d.record = record; d.c = &c; d.err = err; d.errlen = errlen;
    d.mask = 0xFF;
    hrange *hr = NULL;
    span *spans = NULL;
    size_t nhr = 0, nspans = 0;
    uint8_t *raw = NULL, *comp = NULL, *out = NULL, *span_buf = NULL;
    int rc = VG_ERR;
    if (layout_ranges(&c, &hr, &nhr, &spans, &nspans)) { seterr(err, errlen, "CHD: hunks overlap each other, the header, the metadata or the map"); goto done; }
    /* hunks lie in the container in their own order (chdman's): the encoder places them by the map, but decode writes
     * their content in hunk order, which is logical order, so any order would do; nothing to check */
    if (codec_init(&d.k, c.hunkbytes)) { seterr(err, errlen, "CHD: out of memory"); goto done; }
    raw = malloc(c.hunkbytes);
    comp = malloc((size_t)c.hunkbytes + 64);
    out = malloc((size_t)c.hunkbytes * 2 + 64);
    d.gcrc = calloc((c.hunks + GROUP - 1) / GROUP + 1, sizeof *d.gcrc);
    uint64_t subn = 0;
    if (c.cd) for (uint32_t i = 0; i < c.ntracks; ++i) if (c.trk[i].sub) subn += (uint64_t)c.trk[i].frames * SUBCODE;
    if (subn > (512ull << 20)) { seterr(err, errlen, "CHD: subcode too large"); goto done; }
    d.sub = malloc(subn ? (size_t)subn : 1);
    d.sub_base = c.content_size - subn;
    if (!raw || !comp || !out || !d.gcrc || !d.sub) { seterr(err, errlen, "CHD: out of memory"); goto done; }
    for (uint32_t i = 0; i < 4; ++i)
        if (c.comp[i] && tag_uses_zlib(c.comp[i])) {
            d.s.kat_set = 1;
            if (vgz_kat(&CHDMAN_ZLIB, &d.s.kat) != VG_OK) { seterr(err, errlen, "CHD: zlib does not start"); goto done; }
        }
    /* the spans first */
    for (size_t i = 0; i < nspans; ++i) {
        uint8_t tmp[65536];
        for (uint64_t at = 0; at < spans[i].n;) {
            const size_t n = spans[i].n - at < sizeof tmp ? (size_t)(spans[i].n - at) : sizeof tmp;
            if (rd(r, spans[i].at + at, tmp, n) || record->write(record->ctx, tmp, n)) { seterr(err, errlen, "CHD: the container does not read"); goto done; }
            at += n;
            d.rec_at += n;
        }
    }
    sha1 sh;
    sha1_init(&sh);
    for (uint32_t h = 0; h < c.hunks; ++h) {
        const chunk *e = &c.hunk[h];
        if (read_raw(&d, h, comp, raw, 0)) goto done;
        const uint64_t base = (uint64_t)h * c.hunkbytes;
        sha1_update(&sh, raw, (size_t)(c.logical - base < c.hunkbytes ? c.logical - base : c.hunkbytes));
        if (e->type <= 3) {
            if (try_settings(&d, hunk_tag(&c, e), raw, comp, e->len, out)) {
                d.gcrc[h / GROUP] = (uint32_t)crc32(d.gcrc[h / GROUP], comp, e->len);
                d.made++;
            } else {
                if (add_blob(&d, 0, h, comp, e->len)) { seterr(err, errlen, "CHD: the record does not write"); goto done; }
                d.fallbacks++;
            }
        } else if (e->type == H_NONE) d.gcrc[h / GROUP] = (uint32_t)crc32(d.gcrc[h / GROUP], comp, e->len);
        if (scatter(&d, h, raw)) { if (!err[0]) seterr(err, errlen, "CHD: the content does not write"); goto done; }
    }
    uint8_t got[20];
    static const uint8_t zero[20];
    sha1_final(&sh, got);
    if (memcmp(c.rawsha1, zero, 20) != 0 && memcmp(got, c.rawsha1, 20) != 0) { seterr(err, errlen, "CHD: the data's SHA-1 is not the header's"); goto done; }
    if (subn && put_content(&d, d.sub, (size_t)subn)) { seterr(err, errlen, "CHD: the content does not write"); goto done; }
    if (d.content_at != c.content_size) { seterr(err, errlen, "CHD: the content is %llu bytes, not %llu", (unsigned long long)d.content_at, (unsigned long long)c.content_size); goto done; }
    for (int k = 0; k < 8; ++k) if (d.mask >> k & 1) { d.s.fb = FBS[k / 4]; d.s.flavour = FLAVOURS[k % 4]; break; }
    if (write_index(&d, spans, nspans, d.rec_at)) goto done;
    rc = VG_OK;
done:
    codec_free(&d.k);
    free(raw); free(comp); free(out); free(span_buf); free(hr); free(spans); free(d.blobs); free(d.gcrc); free(d.sub);
    chd_free(&c);
    return rc;
}

/* ---- the encoder -------------------------------------------------------------------------------------------------- */

typedef struct enc {
    const vg_reader *content, *record;
    chd c;
    settings s;
    span *spans;                     /* container ranges, their bytes from record offset rspan[i] */
    uint64_t *rspan;
    size_t nspans;
    hrange *hr;                      /* the hunks' container ranges in container order */
    size_t nhr;
    uint64_t *fb_rec;                /* per hunk: its fallback bytes' record offset + 1 (0: none) */
    exc *ex;
    size_t nex;
    uint32_t *gcrc;
    codec k;
    /* the made group */
    uint32_t group;                  /* UINT32_MAX: none */
    uint8_t *gbuf;
    uint64_t gofs[GROUP + 1];
    uint8_t *raw, *sec;
} enc;

static void enc_free(enc *e)
{
    if (!e) return;
    chd_free(&e->c);
    free(e->spans); free(e->rspan); free(e->hr); free(e->fb_rec); free(e->ex); free(e->gcrc); free(e->gbuf);
    free(e->raw); free(e->sec);
    codec_free(&e->k);
    free(e);
}

/* a reader over the spans (the container's bytes the record keeps): header, metadata and map parse from it */
static int span_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    enc *e = ctx;
    uint8_t *p = buf;
    while (n) {
        size_t lo = 0, hi = e->nspans;
        while (lo < hi) { const size_t mid = (lo + hi) / 2; if (e->spans[mid].at + e->spans[mid].n <= at) lo = mid + 1; else hi = mid; }
        if (lo == e->nspans || at < e->spans[lo].at) return VG_ERR;
        const uint64_t in = at - e->spans[lo].at, k = e->spans[lo].n - in < n ? e->spans[lo].n - in : n;
        if (rd(e->record, e->rspan[lo] + in, p, (size_t)k)) return VG_ERR;
        p += k; at += k; n -= (size_t)k;
    }
    return VG_OK;
}

static int read_trailer(const vg_reader *record, uint8_t **index, uint64_t *index_at, uint64_t *index_n, char *err, size_t errlen)
{
    uint8_t t[TRAILER];
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) || memcmp(t, TRAILER_MAGIC, 8) != 0) {
        seterr(err, errlen, "CHD: not a CHD record");
        return VG_ERR;
    }
    uint64_t at = 0, n = 0;
    for (int i = 0; i < 8; ++i) { at |= (uint64_t)t[8 + i] << (8 * i); n |= (uint64_t)t[16 + i] << (8 * i); }
    if (n > MAX_INDEX || at > record->size - TRAILER || n != record->size - TRAILER - at) { seterr(err, errlen, "CHD: the record's index does not fit"); return VG_ERR; }
    *index = malloc(n ? (size_t)n : 1);
    if (!*index) { seterr(err, errlen, "CHD: out of memory"); return VG_ERR; }
    if (rd(record, at, *index, (size_t)n)) { free(*index); *index = NULL; seterr(err, errlen, "CHD: the record does not read"); return VG_ERR; }
    *index_at = at;
    *index_n = n;
    return VG_OK;
}

static void *chd_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    uint8_t *ix = NULL;
    uint64_t ix_at = 0, ix_n = 0;
    if (read_trailer(record, &ix, &ix_at, &ix_n, err, errlen)) return NULL;
    enc *e = calloc(1, sizeof *e);
    if (!e) { free(ix); seterr(err, errlen, "CHD: out of memory"); return NULL; }
    e->content = content;
    e->record = record;
    e->group = UINT32_MAX;
    ibuf b = { ix, (size_t)ix_n, 0, 0 };
    const uint64_t size = ib_v(&b), hunks = ib_v(&b);
    e->s.fb = (int)ib_v(&b);
    e->s.flavour = (unsigned)ib_v(&b);
    e->s.kat_set = (int)ib_v(&b);
    e->s.kat = ib_u32(&b);
    const uint64_t group = ib_v(&b), nspans = ib_v(&b);
    if (b.bad || group != GROUP || nspans > ix_n || (e->s.fb != 64 && e->s.fb != 32) || e->s.flavour > 3) goto bad;
    e->spans = malloc((nspans ? nspans : 1) * sizeof *e->spans);
    e->rspan = malloc((nspans ? nspans : 1) * sizeof *e->rspan);
    if (!e->spans || !e->rspan) goto oom;
    e->nspans = (size_t)nspans;
    uint64_t rat = 0, prev_end = 0;
    for (size_t i = 0; i < e->nspans; ++i) {
        e->spans[i].at = ib_v(&b);
        e->spans[i].n = ib_v(&b);
        if (b.bad || e->spans[i].at < prev_end || (i && e->spans[i].at == prev_end) || !e->spans[i].n ||
            e->spans[i].n > size || e->spans[i].at > size - e->spans[i].n || e->spans[i].n > ix_at - rat) goto bad;
        e->rspan[i] = rat;
        rat += e->spans[i].n;
        prev_end = e->spans[i].at + e->spans[i].n;
    }
    /* the container's structure, from the spans */
    vg_reader vr = { e, size, span_read };
    if (chd_parse(&vr, &e->c, err, errlen)) { enc_free(e); free(ix); return NULL; }
    if (e->c.hunks != hunks) goto bad;
    span *sp = NULL;
    size_t nsp = 0;
    if (layout_ranges(&e->c, &e->hr, &e->nhr, &sp, &nsp)) goto bad;
    int same = nsp == e->nspans;
    for (size_t i = 0; same && i < nsp; ++i) same = sp[i].at == e->spans[i].at && sp[i].n == e->spans[i].n;
    free(sp);
    if (!same) goto bad;
    /* the blobs */
    const uint64_t nblobs = ib_v(&b);
    if (b.bad || nblobs > ix_n) goto bad;
    e->fb_rec = calloc(e->c.hunks ? e->c.hunks : 1, sizeof *e->fb_rec);
    e->ex = malloc((nblobs ? nblobs : 1) * sizeof *e->ex);
    if (!e->fb_rec || !e->ex) goto oom;
    uint64_t lasth = 0, laste = 0;
    for (uint64_t i = 0; i < nblobs; ++i) {
        const uint64_t kind = ib_v(&b), key = ib_v(&b), n = ib_v(&b);
        if (b.bad || n > ix_at - rat) goto bad;
        if (kind == 0) {
            const uint64_t h = lasth + key;
            if (h >= e->c.hunks || e->c.hunk[h].type > 3 || n != e->c.hunk[h].len || e->fb_rec[h]) goto bad;
            e->fb_rec[h] = rat + 1;
            lasth = h;
        } else if (kind == 1) {
            const uint64_t at = laste + key;
            if (!n || at > (uint64_t)e->c.hunks * e->c.hunkbytes || n > (uint64_t)e->c.hunks * e->c.hunkbytes - at) goto bad;
            e->ex[e->nex].at = at; e->ex[e->nex].n = n; e->ex[e->nex].rec = rat; e->nex++;
            laste = at + n;
        } else goto bad;
        rat += n;
    }
    if (rat != ix_at) goto bad;
    const uint64_t groups = ib_v(&b);
    if (b.bad || groups != (e->c.hunks + GROUP - 1) / GROUP) goto bad;
    e->gcrc = malloc((groups ? groups : 1) * sizeof *e->gcrc);
    if (!e->gcrc) goto oom;
    for (uint64_t g = 0; g < groups; ++g) e->gcrc[g] = ib_u32(&b);
    if (b.bad || b.at != b.n) goto bad;
    if (e->c.content_size != content->size) { seterr(err, errlen, "CHD: the content is %llu bytes, the record wants %llu", (unsigned long long)content->size, (unsigned long long)e->c.content_size); goto fail; }
    /* zlib: this build's must make chdman's bytes */
    if (e->s.kat_set) {
        uint32_t mine = 0;
        if (vgz_kat(&CHDMAN_ZLIB, &mine) != VG_OK || mine != e->s.kat) {
            seterr(err, errlen, "CHD: this build's zlib %s does not deflate as the one that decoded the record (checked with zlib %s)", zlibVersion(), VGZ_ZLIB_CHECKED);
            goto fail;
        }
    }
    if (codec_init(&e->k, e->c.hunkbytes)) goto oom;
    e->gbuf = malloc((size_t)e->c.hunkbytes * GROUP + 64);
    e->raw = malloc(e->c.hunkbytes);
    e->sec = malloc((size_t)e->c.hunkbytes + 64);
    if (!e->gbuf || !e->raw || !e->sec) goto oom;
    free(ix);
    return e;
bad:
    seterr(err, errlen, "CHD: the record does not read");
    goto fail;
oom:
    seterr(err, errlen, "CHD: out of memory");
fail:
    enc_free(e);
    free(ix);
    return NULL;
}

/* hunk h's logical bytes from the content and the exceptions */
static int assemble(enc *e, uint32_t h, uint8_t *raw)
{
    const chd *c = &e->c;
    const uint64_t base = (uint64_t)h * c->hunkbytes;
    const uint64_t valid = c->logical - base < c->hunkbytes ? c->logical - base : c->hunkbytes;
    memset(raw, 0, c->hunkbytes);
    if (!c->cd) {
        if (rd(e->content, base, raw, (size_t)valid)) return VG_ERR;
    } else {
        const uint32_t frames = (uint32_t)(valid / FRAME);
        for (uint32_t f = 0; f < frames; ++f) {
            uint8_t *fr = raw + (size_t)f * FRAME;
            uint64_t fit = 0;
            const uint32_t ti = frame_track(c, (base + (uint64_t)f * FRAME) / FRAME, &fit);
            if (ti == c->ntracks) continue;
            const track *t = &c->trk[ti];
            if (rd(e->content, t->content_at + fit * t->datasize, fr, t->datasize)) return VG_ERR;
            if (t->audio) swap16(fr, t->datasize);
            if (t->sub && rd(e->content, t->sub_at + fit * SUBCODE, fr + SECTOR, SUBCODE)) return VG_ERR;
        }
    }
    /* exceptions within [base, base + hunkbytes) */
    size_t lo = 0, hi = e->nex;
    while (lo < hi) { const size_t mid = (lo + hi) / 2; if (e->ex[mid].at + e->ex[mid].n <= base) lo = mid + 1; else hi = mid; }
    for (size_t i = lo; i < e->nex && e->ex[i].at < base + c->hunkbytes; ++i) {
        const uint64_t a = e->ex[i].at > base ? e->ex[i].at : base;
        const uint64_t z = e->ex[i].at + e->ex[i].n < base + c->hunkbytes ? e->ex[i].at + e->ex[i].n : base + c->hunkbytes;
        if (rd(e->record, e->ex[i].rec + (a - e->ex[i].at), raw + (a - base), (size_t)(z - a))) return VG_ERR;
    }
    return VG_OK;
}

/* makes group g's hunks (their compressed bytes, back to back) and checks its CRC */
static int make_group(enc *e, uint32_t g, char *err, size_t errlen)
{
    const chd *c = &e->c;
    uint32_t crc = 0;
    uint64_t at = 0;
    for (uint32_t i = 0; i < GROUP; ++i) {
        const uint32_t h = g * GROUP + i;
        e->gofs[i] = at;
        if (h >= c->hunks) continue;
        const chunk *x = &c->hunk[h];
        if (x->type == H_NONE) {
            if (assemble(e, h, e->gbuf + at)) { seterr(err, errlen, "CHD: the content does not read"); return VG_ERR; }
        } else if (x->type <= 3 && !e->fb_rec[h]) {
            if (assemble(e, h, e->raw)) { seterr(err, errlen, "CHD: the content does not read"); return VG_ERR; }
            const uint32_t n = hunk_encode(&e->k, c->comp[x->type], e->raw, c->hunkbytes, &e->s, e->gbuf + at);
            if (n != x->len) { seterr(err, errlen, "CHD: hunk %u is not made again (%u bytes, not %u)", h, n, x->len); return VG_ERR; }
        } else continue;
        crc = (uint32_t)crc32(crc, e->gbuf + at, x->len);
        at += x->len;
    }
    e->gofs[GROUP] = at;
    if (crc != e->gcrc[g]) { seterr(err, errlen, "CHD: hunks %u-%u are not made again (their CRC differs)", g * GROUP, g * GROUP + GROUP - 1); return VG_ERR; }
    e->group = g;
    return VG_OK;
}

static int chd_encode(void *ep, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    enc *e = ep;
    uint8_t *p = buf;
    if (at > e->c.size || n > e->c.size - at) { seterr(err, errlen, "CHD: past the container's end"); return VG_ERR; }
    while (n) {
        /* a span? */
        size_t lo = 0, hi = e->nspans;
        while (lo < hi) { const size_t mid = (lo + hi) / 2; if (e->spans[mid].at + e->spans[mid].n <= at) lo = mid + 1; else hi = mid; }
        if (lo < e->nspans && at >= e->spans[lo].at) {
            const uint64_t in = at - e->spans[lo].at, k = e->spans[lo].n - in < n ? e->spans[lo].n - in : n;
            if (rd(e->record, e->rspan[lo] + in, p, (size_t)k)) { seterr(err, errlen, "CHD: the record does not read"); return VG_ERR; }
            p += k; at += k; n -= (size_t)k;
            continue;
        }
        /* a hunk */
        lo = 0; hi = e->nhr;
        while (lo < hi) { const size_t mid = (lo + hi) / 2; if (e->hr[mid].at + e->hr[mid].n <= at) lo = mid + 1; else hi = mid; }
        if (lo == e->nhr || at < e->hr[lo].at) { seterr(err, errlen, "CHD: no hunk at %llu", (unsigned long long)at); return VG_ERR; }
        const uint32_t h = e->hr[lo].hunk;
        const uint64_t in = at - e->hr[lo].at, k = e->hr[lo].n - in < n ? e->hr[lo].n - in : n;
        if (e->fb_rec[h]) {
            if (rd(e->record, e->fb_rec[h] - 1 + in, p, (size_t)k)) { seterr(err, errlen, "CHD: the record does not read"); return VG_ERR; }
        } else {
            const uint32_t g = h / GROUP;
            if (e->group != g && make_group(e, g, err, errlen)) { e->group = UINT32_MAX; return VG_ERR; }
            memcpy(p, e->gbuf + e->gofs[h % GROUP] + in, (size_t)k);
        }
        p += k; at += k; n -= (size_t)k;
    }
    return VG_OK;
}

static uint64_t chd_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    (void)content;
    uint8_t *ix = NULL;
    uint64_t at = 0, n = 0;
    if (read_trailer(record, &ix, &at, &n, err, errlen)) return UINT64_MAX;
    ibuf b = { ix, (size_t)n, 0, 0 };
    const uint64_t size = ib_v(&b);
    free(ix);
    if (b.bad) { seterr(err, errlen, "CHD: the record does not read"); return UINT64_MAX; }
    return size;
}

static void chd_encoder_close(void *e) { enc_free(e); }

const vg_plugin vg_plugin_chd = {
    VG_PLUGIN_ABI, "CHD", 1,
    "MAME CHD v5 (cdlz, cdzl, cdfl, lzma, zlib, huff, flac hunks): CD tracks or the logical image",
    chd_recognise, chd_list, chd_decode, chd_encoded_size, chd_encoder_open, chd_encode, chd_encoder_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
