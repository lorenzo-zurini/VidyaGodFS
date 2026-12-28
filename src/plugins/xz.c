/* xz.c - the XZ format plugin, versions 1 to 4 (vgplugin.h): .xz files (one stream or several, with stream padding), their
 * content the decoded bytes of all their blocks as one file ("data"). It reads no side inputs.
 *
 * THE FORMAT. A stream is a 12-byte header (magic FD 37 7A 58 5A 00, two flag bytes naming the check, their CRC-32),
 * BLOCKS, an index and a 12-byte footer; streams may follow each other with zero padding between. A block is a header (its
 * size, flags, optional compressed and uncompressed sizes, the filter chain, padding, a CRC-32), its compressed data,
 * zero padding to 4 bytes and its check. This plugin reads blocks whose filter chain is LZMA2 alone (what xz writes
 * unless told otherwise); a file with any other block is refused (its blocks would need BCJ or delta, not built in).
 *
 * Every byte that is not a block's LZMA2 data (stream headers and footers, block headers, padding, checks, indexes,
 * whatever follows the last stream) is LAYOUT, kept as it is in the record: a few dozen bytes per block. Each block's
 * LZMA2 data is a UNIT: MADE when liblzma 5.4.5's encoder (as lzmaenc.c reimplements it: XZ545) makes it again from the
 * block's decoded bytes at one of xz's presets whose dictionary is the block's (0-9, normal or extreme: 6 first, xz's
 * default, single-threaded or not: a block's data is the same), else RAW (its bytes in the record).
 *
 * The record keeps a CRC-32 of every 1 MiB of a made unit's data; the encoder gives no byte of a segment until it has made
 * the whole segment and its CRC is the record's, so an encoder that made other bytes is refused there, never wrong bytes.
 *
 * Decoding is ours too (lzmadec.c), and every block's check (CRC-32, CRC-64 or SHA-256, by the stream's flags) is
 * verified as the block is inflated: a damaged block refuses the file. (The library's .xz files are all LZMA2 alone.)
 *
 * RECORD: the layout and the raw units' bytes, in file order; then the INDEX, all varints: the number of units, per unit
 * the layout bytes before it, its data's bytes, its decoded bytes, its kind (0 raw, 1 made), its preset (made: 0-9, +16
 * when extreme) and dictionary properties byte, and (made) its segment CRCs; then the layout bytes after the last unit;
 * then a 40-byte trailer: "VGXZREC1", the file's size, the content's size, where the index begins and how long it is.
 *
 * LIST and DECODE both walk the file first, inflating every block once to find where its data ends (its header need not
 * say) and its decoded size. DECODE then tries the presets per block: each try makes the block's data again from its
 * decoded bytes (inflated again) and compares as it goes, stopping at the first difference. The ENCODER makes a made
 * unit's data from its start, forward (a read before what it has made starts it again).
 *
 * VERSION 2 decodes as version 1, and takes blocks whose filter chain is DELTA then LZMA2 too (xz --delta=dist=N --lzma2:
 * shared-mime-info's test file good-1-delta-lzma2.tiff.xz in TimeSplitters' system sources): the content is the bytes
 * after the delta filter is undone (each byte plus the one `distance` bytes before it, 0 before the block's start, as
 * liblzma's delta decoder), the block's check verified over them; the unit is the LZMA2 data as before, made again from
 * the content with the delta filter done again (its exact inverse) before the encoder. A record with such a block ends
 * "VGXZREC2" and keeps one more varint per unit (its delta distance, 0 for none); otherwise it is version 1's record.
 * Version 1 is unchanged (it refuses those files, as before).
 *
 * VERSION 3 decodes as version 2, and takes blocks whose filter chain is up to three filters before LZMA2, each delta or
 * a branch converter (bcj.h: x86, PowerPC, IA-64, ARM, ARM-Thumb, SPARC, ARM64; with no properties or a 4-byte start
 * offset): xz's --x86, --arm64, --sparc, … and chains of them (xz-utils' test files good-1-x86-lzma2.xz,
 * good-1-3delta-lzma2.xz, good-1-arm64-lzma2-2.xz in TimeSplitters' system sources). The content is the bytes after
 * every filter is undone (the last first, as liblzma runs them; a branch converter gives the bytes it could not decide
 * at the block's end as they are), the block's check verified over them; the unit is the LZMA2 data, made again from
 * the content with the filters done again in order. A record with a branch converter or more than one filter ends
 * "VGXZREC3" and keeps, per unit, its filters (their number; each one's ID and its delta distance or start offset);
 * otherwise it is version 2's (or version 1's) record. Versions 1 and 2 are unchanged.
 *
 * VERSION 4 (arc-lzmazoo, 12-28: no fallbacks) decodes as version 3, but every block's LZMA2 data must be MADE: a block
 * no setting here makes refuses the file (no RAW unit, ever). Its settings are xz's presets 0-9, normal and extreme, each
 * with the BLOCK'S OWN dictionary (its filter properties) and the STREAM'S OWN lc, lp and pb (the props byte of its first
 * LZMA chunk that has one; 3, 0, 2 when none does): what xz writes for --lzma2=preset=P,dict=D,lc=L,lp=P,pb=B (liblzma's
 * lzma_lzma_preset, then those options). Found with the releases themselves (liblzma is public domain before 5.6 and
 * 0BSD after; xz 4.999.9beta, 5.0.8, 5.2.5, 5.2.12, 5.4.0, 5.4.4, 5.4.6, 5.6.2 and 5.8.1 built in scratch and run):
 *   - xz-utils_5.6.1+really5.4.5.orig.tar.xz (TimeSplitters' system sources, xz 5.4.5's release tarball): xz
 *     --check=sha256 --lzma2=preset=6e,lc=4,pb=0 (8 MiB), made so by every release from 5.2.12 to 5.8.1;
 *   - shared-mime-info's good-1-delta-lzma2.tiff.xz (xz-utils' test file): xz --check=crc32 --delta=dist=3
 *     --lzma2=preset=6e,dict=1MiB,pb=0, made so by 5.0.8 to 5.4.6 (not 4.999.9beta, 5.6.2 or 5.8.1);
 * and every preset whose dictionary is the block's with lc 3, lp 0, pb 2 is version 3's exact path, kept. Its record
 * ends "VGXZREC4" and keeps, per unit, version 3's fields (its filters always) and the props byte (lc, lp, pb) after its
 * dictionary's; every unit is made (the kind field is always 1). Its encoder refuses another record. A damaged block (a
 * check that differs, data that does not inflate) refuses the file, as before: the file is one stream, so kept whole it
 * is kept exactly as shipped. record_kept: 0 for a version 4 record (layout: headers, indexes, padding, checks, each
 * unit's settings and its data's CRCs per MiB).
 *
 * Bounds: at most 2^24 blocks; a block's decoded bytes at most 2^46. Recognised: the stream magic and its header's CRC.
 */
#include "bcj.h"
#include "lzmadec.h"
#include "lzmaenc.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define TRAILER 40
#define BUFN (1u << 20)
#define SEG (1u << 20)
#define MAX_UNITS (1u << 24)
static const unsigned char MAGIC[8] = { 'V', 'G', 'X', 'Z', 'R', 'E', 'C', '1' };
static const unsigned char MAGIC2[8] = { 'V', 'G', 'X', 'Z', 'R', 'E', 'C', '2' };   /* (version 2) with delta distances */
static const unsigned char MAGIC3[8] = { 'V', 'G', 'X', 'Z', 'R', 'E', 'C', '3' };   /* (version 3) with filter chains */
static const unsigned char MAGIC4[8] = { 'V', 'G', 'X', 'Z', 'R', 'E', 'C', '4' };   /* (version 4) with lc lp pb, every unit made */

/* (version 2) the delta filter, as liblzma's: a ring of the last 256 bytes before the filter (decode: after undoing it) */
typedef struct xdelta { unsigned char hist[256]; unsigned pos, dist; } xdelta;
static void delta_start(xdelta *d, unsigned dist) { memset(d->hist, 0, sizeof d->hist); d->pos = 0; d->dist = dist; }
static void delta_dec(xdelta *d, unsigned char *b, size_t n)
{
    for (size_t i = 0; i < n; ++i) { b[i] = (unsigned char)(b[i] + d->hist[(d->dist + d->pos) & 0xFF]); d->hist[d->pos-- & 0xFF] = b[i]; }
}
static void delta_enc(xdelta *d, unsigned char *b, size_t n)
{
    for (size_t i = 0; i < n; ++i) { const unsigned char t = d->hist[(d->dist + d->pos) & 0xFF]; d->hist[d->pos-- & 0xFF] = b[i]; b[i] = (unsigned char)(b[i] - t); }
}
/* (version 3) a block's filters before its LZMA2: delta (ID 0x03, its distance) and the branch converters (IDs 0x04 x86,
 * 0x05 PowerPC, 0x06 IA-64, 0x07 ARM, 0x08 ARM-Thumb, 0x09 SPARC, 0x0A ARM64; their start offset) as a CHAIN of up to
 * three, run as liblzma runs them: encoding, the first filter first; decoding, the last first. A branch converter keeps
 * back the bytes it cannot yet decide (bcj.h) until more come, and gives them as they are at the block's end. */
#define MAXF 3u
#define XF_DELTA 0x03u
typedef struct xfilt { unsigned id; uint32_t prop; } xfilt;   /* delta: its distance; a branch converter: its start */
static int bcj_kind(unsigned id) { return id >= 0x04 && id <= 0x0A ? (int)(id - 0x04) + VGBCJ_X86 : 0; }
typedef struct xstage { xfilt f; xdelta d; vgbcj b; unsigned char *w, *o; size_t pend; } xstage;
typedef struct xchain { unsigned nf; int enc; xstage s[MAXF]; } xchain;
#define XCH_ROOM ((1u << 20) + 64u)
static void chain_free(xchain *c) { for (unsigned i = 0; i < MAXF; ++i) { free(c->s[i].w); free(c->s[i].o); } memset(c, 0, sizeof *c); }
/* a chain of nf filters (from a block's first), encoding or decoding; -1 when out of memory */
static int chain_init(xchain *c, const xfilt *f, unsigned nf, int enc)
{
    memset(c, 0, sizeof *c);
    c->nf = nf; c->enc = enc;
    for (unsigned i = 0; i < nf; ++i) {
        xstage *st = &c->s[i];
        st->f = f[i];
        st->w = malloc(XCH_ROOM); st->o = malloc(XCH_ROOM);
        if (!st->w || !st->o) { chain_free(c); return -1; }
        if (f[i].id == XF_DELTA) delta_start(&st->d, f[i].prop);
        else vgbcj_init(&st->b, bcj_kind(f[i].id), f[i].prop, enc);
    }
    return 0;
}
/* in[0, n) (at most 1 MiB) through the chain; *out: what comes out (valid until the next call); final: the block's end
 * (everything kept back comes out) */
static size_t chain_run(xchain *c, const unsigned char *in, size_t n, int final, const unsigned char **out)
{
    const unsigned char *p = in;
    size_t pn = n;
    for (unsigned k = 0; k < c->nf; ++k) {
        xstage *st = &c->s[c->enc ? k : c->nf - 1 - k];
        memcpy(st->w + st->pend, p, pn);
        size_t total = st->pend + pn, done;
        if (st->f.id == XF_DELTA) { if (c->enc) delta_enc(&st->d, st->w, total); else delta_dec(&st->d, st->w, total); done = total; }
        else { done = vgbcj_run(&st->b, st->w, total); if (final) done = total; }
        memcpy(st->o, st->w, done);
        memmove(st->w, st->w + done, total - done);
        st->pend = total - done;
        p = st->o; pn = done;
    }
    *out = p;
    return pn;
}

static const unsigned char XZ_MAGIC[6] = { 0xFD, '7', 'z', 'X', 'Z', 0 };
static const unsigned CHECK_SIZE[16] = { 0, 4, 4, 4, 8, 8, 8, 16, 16, 16, 32, 32, 32, 64, 64, 64 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const unsigned char *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* an xz VLI from p[0, n) at *i */
static int xvli(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int k = 0; k < 9; ++k) {
        if (*i >= n) return -1;
        unsigned b = p[(*i)++];
        *v |= (uint64_t)(b & 0x7f) << (7 * k);
        if (!(b & 0x80)) return (b == 0 && k > 0) ? -1 : 0;
    }
    return -1;
}

static uint32_t dict_of(unsigned props) { return props == 40 ? 0xFFFFFFFFu : (uint32_t)(2 | (props & 1)) << (props / 2 + 11); }

/* ---- the blocks' checks: CRC-32, CRC-64 (ECMA-182), SHA-256 -------------------------------------------------------- */

typedef struct xcheck {
    unsigned type;                     /* 1 CRC-32, 4 CRC-64, 10 SHA-256; others are not verified */
    uLong crc32v;
    uint64_t crc64v;
    uint32_t h[8];
    unsigned char blk[64];
    uint64_t total;
} xcheck;

/* the CRC-64 table (ECMA-182, reflected: 0xC96C5795D7870F42) */
static const uint64_t crc64_tab[256] = {
    0x0000000000000000ULL, 0xB32E4CBE03A75F6FULL, 0xF4843657A840A05BULL, 0x47AA7AE9ABE7FF34ULL,
    0x7BD0C384FF8F5E33ULL, 0xC8FE8F3AFC28015CULL, 0x8F54F5D357CFFE68ULL, 0x3C7AB96D5468A107ULL,
    0xF7A18709FF1EBC66ULL, 0x448FCBB7FCB9E309ULL, 0x0325B15E575E1C3DULL, 0xB00BFDE054F94352ULL,
    0x8C71448D0091E255ULL, 0x3F5F08330336BD3AULL, 0x78F572DAA8D1420EULL, 0xCBDB3E64AB761D61ULL,
    0x7D9BA13851336649ULL, 0xCEB5ED8652943926ULL, 0x891F976FF973C612ULL, 0x3A31DBD1FAD4997DULL,
    0x064B62BCAEBC387AULL, 0xB5652E02AD1B6715ULL, 0xF2CF54EB06FC9821ULL, 0x41E11855055BC74EULL,
    0x8A3A2631AE2DDA2FULL, 0x39146A8FAD8A8540ULL, 0x7EBE1066066D7A74ULL, 0xCD905CD805CA251BULL,
    0xF1EAE5B551A2841CULL, 0x42C4A90B5205DB73ULL, 0x056ED3E2F9E22447ULL, 0xB6409F5CFA457B28ULL,
    0xFB374270A266CC92ULL, 0x48190ECEA1C193FDULL, 0x0FB374270A266CC9ULL, 0xBC9D3899098133A6ULL,
    0x80E781F45DE992A1ULL, 0x33C9CD4A5E4ECDCEULL, 0x7463B7A3F5A932FAULL, 0xC74DFB1DF60E6D95ULL,
    0x0C96C5795D7870F4ULL, 0xBFB889C75EDF2F9BULL, 0xF812F32EF538D0AFULL, 0x4B3CBF90F69F8FC0ULL,
    0x774606FDA2F72EC7ULL, 0xC4684A43A15071A8ULL, 0x83C230AA0AB78E9CULL, 0x30EC7C140910D1F3ULL,
    0x86ACE348F355AADBULL, 0x3582AFF6F0F2F5B4ULL, 0x7228D51F5B150A80ULL, 0xC10699A158B255EFULL,
    0xFD7C20CC0CDAF4E8ULL, 0x4E526C720F7DAB87ULL, 0x09F8169BA49A54B3ULL, 0xBAD65A25A73D0BDCULL,
    0x710D64410C4B16BDULL, 0xC22328FF0FEC49D2ULL, 0x85895216A40BB6E6ULL, 0x36A71EA8A7ACE989ULL,
    0x0ADDA7C5F3C4488EULL, 0xB9F3EB7BF06317E1ULL, 0xFE5991925B84E8D5ULL, 0x4D77DD2C5823B7BAULL,
    0x64B62BCAEBC387A1ULL, 0xD7986774E864D8CEULL, 0x90321D9D438327FAULL, 0x231C512340247895ULL,
    0x1F66E84E144CD992ULL, 0xAC48A4F017EB86FDULL, 0xEBE2DE19BC0C79C9ULL, 0x58CC92A7BFAB26A6ULL,
    0x9317ACC314DD3BC7ULL, 0x2039E07D177A64A8ULL, 0x67939A94BC9D9B9CULL, 0xD4BDD62ABF3AC4F3ULL,
    0xE8C76F47EB5265F4ULL, 0x5BE923F9E8F53A9BULL, 0x1C4359104312C5AFULL, 0xAF6D15AE40B59AC0ULL,
    0x192D8AF2BAF0E1E8ULL, 0xAA03C64CB957BE87ULL, 0xEDA9BCA512B041B3ULL, 0x5E87F01B11171EDCULL,
    0x62FD4976457FBFDBULL, 0xD1D305C846D8E0B4ULL, 0x96797F21ED3F1F80ULL, 0x2557339FEE9840EFULL,
    0xEE8C0DFB45EE5D8EULL, 0x5DA24145464902E1ULL, 0x1A083BACEDAEFDD5ULL, 0xA9267712EE09A2BAULL,
    0x955CCE7FBA6103BDULL, 0x267282C1B9C65CD2ULL, 0x61D8F8281221A3E6ULL, 0xD2F6B4961186FC89ULL,
    0x9F8169BA49A54B33ULL, 0x2CAF25044A02145CULL, 0x6B055FEDE1E5EB68ULL, 0xD82B1353E242B407ULL,
    0xE451AA3EB62A1500ULL, 0x577FE680B58D4A6FULL, 0x10D59C691E6AB55BULL, 0xA3FBD0D71DCDEA34ULL,
    0x6820EEB3B6BBF755ULL, 0xDB0EA20DB51CA83AULL, 0x9CA4D8E41EFB570EULL, 0x2F8A945A1D5C0861ULL,
    0x13F02D374934A966ULL, 0xA0DE61894A93F609ULL, 0xE7741B60E174093DULL, 0x545A57DEE2D35652ULL,
    0xE21AC88218962D7AULL, 0x5134843C1B317215ULL, 0x169EFED5B0D68D21ULL, 0xA5B0B26BB371D24EULL,
    0x99CA0B06E7197349ULL, 0x2AE447B8E4BE2C26ULL, 0x6D4E3D514F59D312ULL, 0xDE6071EF4CFE8C7DULL,
    0x15BB4F8BE788911CULL, 0xA6950335E42FCE73ULL, 0xE13F79DC4FC83147ULL, 0x521135624C6F6E28ULL,
    0x6E6B8C0F1807CF2FULL, 0xDD45C0B11BA09040ULL, 0x9AEFBA58B0476F74ULL, 0x29C1F6E6B3E0301BULL,
    0xC96C5795D7870F42ULL, 0x7A421B2BD420502DULL, 0x3DE861C27FC7AF19ULL, 0x8EC62D7C7C60F076ULL,
    0xB2BC941128085171ULL, 0x0192D8AF2BAF0E1EULL, 0x4638A2468048F12AULL, 0xF516EEF883EFAE45ULL,
    0x3ECDD09C2899B324ULL, 0x8DE39C222B3EEC4BULL, 0xCA49E6CB80D9137FULL, 0x7967AA75837E4C10ULL,
    0x451D1318D716ED17ULL, 0xF6335FA6D4B1B278ULL, 0xB199254F7F564D4CULL, 0x02B769F17CF11223ULL,
    0xB4F7F6AD86B4690BULL, 0x07D9BA1385133664ULL, 0x4073C0FA2EF4C950ULL, 0xF35D8C442D53963FULL,
    0xCF273529793B3738ULL, 0x7C0979977A9C6857ULL, 0x3BA3037ED17B9763ULL, 0x888D4FC0D2DCC80CULL,
    0x435671A479AAD56DULL, 0xF0783D1A7A0D8A02ULL, 0xB7D247F3D1EA7536ULL, 0x04FC0B4DD24D2A59ULL,
    0x3886B22086258B5EULL, 0x8BA8FE9E8582D431ULL, 0xCC0284772E652B05ULL, 0x7F2CC8C92DC2746AULL,
    0x325B15E575E1C3D0ULL, 0x8175595B76469CBFULL, 0xC6DF23B2DDA1638BULL, 0x75F16F0CDE063CE4ULL,
    0x498BD6618A6E9DE3ULL, 0xFAA59ADF89C9C28CULL, 0xBD0FE036222E3DB8ULL, 0x0E21AC88218962D7ULL,
    0xC5FA92EC8AFF7FB6ULL, 0x76D4DE52895820D9ULL, 0x317EA4BB22BFDFEDULL, 0x8250E80521188082ULL,
    0xBE2A516875702185ULL, 0x0D041DD676D77EEAULL, 0x4AAE673FDD3081DEULL, 0xF9802B81DE97DEB1ULL,
    0x4FC0B4DD24D2A599ULL, 0xFCEEF8632775FAF6ULL, 0xBB44828A8C9205C2ULL, 0x086ACE348F355AADULL,
    0x34107759DB5DFBAAULL, 0x873E3BE7D8FAA4C5ULL, 0xC094410E731D5BF1ULL, 0x73BA0DB070BA049EULL,
    0xB86133D4DBCC19FFULL, 0x0B4F7F6AD86B4690ULL, 0x4CE50583738CB9A4ULL, 0xFFCB493D702BE6CBULL,
    0xC3B1F050244347CCULL, 0x709FBCEE27E418A3ULL, 0x3735C6078C03E797ULL, 0x841B8AB98FA4B8F8ULL,
    0xADDA7C5F3C4488E3ULL, 0x1EF430E13FE3D78CULL, 0x595E4A08940428B8ULL, 0xEA7006B697A377D7ULL,
    0xD60ABFDBC3CBD6D0ULL, 0x6524F365C06C89BFULL, 0x228E898C6B8B768BULL, 0x91A0C532682C29E4ULL,
    0x5A7BFB56C35A3485ULL, 0xE955B7E8C0FD6BEAULL, 0xAEFFCD016B1A94DEULL, 0x1DD181BF68BDCBB1ULL,
    0x21AB38D23CD56AB6ULL, 0x9285746C3F7235D9ULL, 0xD52F0E859495CAEDULL, 0x6601423B97329582ULL,
    0xD041DD676D77EEAAULL, 0x636F91D96ED0B1C5ULL, 0x24C5EB30C5374EF1ULL, 0x97EBA78EC690119EULL,
    0xAB911EE392F8B099ULL, 0x18BF525D915FEFF6ULL, 0x5F1528B43AB810C2ULL, 0xEC3B640A391F4FADULL,
    0x27E05A6E926952CCULL, 0x94CE16D091CE0DA3ULL, 0xD3646C393A29F297ULL, 0x604A2087398EADF8ULL,
    0x5C3099EA6DE60CFFULL, 0xEF1ED5546E415390ULL, 0xA8B4AFBDC5A6ACA4ULL, 0x1B9AE303C601F3CBULL,
    0x56ED3E2F9E224471ULL, 0xE5C372919D851B1EULL, 0xA26908783662E42AULL, 0x114744C635C5BB45ULL,
    0x2D3DFDAB61AD1A42ULL, 0x9E13B115620A452DULL, 0xD9B9CBFCC9EDBA19ULL, 0x6A978742CA4AE576ULL,
    0xA14CB926613CF817ULL, 0x1262F598629BA778ULL, 0x55C88F71C97C584CULL, 0xE6E6C3CFCADB0723ULL,
    0xDA9C7AA29EB3A624ULL, 0x69B2361C9D14F94BULL, 0x2E184CF536F3067FULL, 0x9D36004B35545910ULL,
    0x2B769F17CF112238ULL, 0x9858D3A9CCB67D57ULL, 0xDFF2A94067518263ULL, 0x6CDCE5FE64F6DD0CULL,
    0x50A65C93309E7C0BULL, 0xE388102D33392364ULL, 0xA4226AC498DEDC50ULL, 0x170C267A9B79833FULL,
    0xDCD7181E300F9E5EULL, 0x6FF954A033A8C131ULL, 0x28532E49984F3E05ULL, 0x9B7D62F79BE8616AULL,
    0xA707DB9ACF80C06DULL, 0x14299724CC279F02ULL, 0x5383EDCD67C06036ULL, 0xE0ADA17364673F59ULL
};

static const uint32_t SHA_K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
    0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
    0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 };
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
static void sha_block(uint32_t *h, const unsigned char *b)
{
    uint32_t w[64], a[8];
    for (int i = 0; i < 16; ++i) w[i] = (uint32_t)b[4 * i] << 24 | (uint32_t)b[4 * i + 1] << 16 | (uint32_t)b[4 * i + 2] << 8 | b[4 * i + 3];
    for (int i = 16; i < 64; ++i) {
        const uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3), s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    memcpy(a, h, sizeof a);
    for (int i = 0; i < 64; ++i) {
        const uint32_t t1 = a[7] + (ROR(a[4], 6) ^ ROR(a[4], 11) ^ ROR(a[4], 25)) + ((a[4] & a[5]) ^ (~a[4] & a[6])) + SHA_K[i] + w[i];
        const uint32_t t2 = (ROR(a[0], 2) ^ ROR(a[0], 13) ^ ROR(a[0], 22)) + ((a[0] & a[1]) ^ (a[0] & a[2]) ^ (a[1] & a[2]));
        memmove(a + 1, a, 7 * sizeof a[0]);
        a[4] += t1;
        a[0] = t1 + t2;
    }
    for (int i = 0; i < 8; ++i) h[i] += a[i];
}

static void check_start(xcheck *x, unsigned type)
{
    static const uint32_t H0[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    memset(x, 0, sizeof *x);
    x->type = type;
    x->crc32v = crc32(0, NULL, 0);
    x->crc64v = ~0ull;
    memcpy(x->h, H0, sizeof H0);
}

static int check_sink(void *user, const unsigned char *p, size_t n)
{
    xcheck *x = user;
    if (x->type == 1) {
        for (size_t i = 0; i < n;) { uInt k = n - i > (1u << 30) ? (1u << 30) : (uInt)(n - i); x->crc32v = crc32(x->crc32v, p + i, k); i += k; }
    } else if (x->type == 4) {
        uint64_t c = x->crc64v;
        for (size_t i = 0; i < n; ++i) c = crc64_tab[(c ^ p[i]) & 0xFF] ^ (c >> 8);
        x->crc64v = c;
    } else if (x->type == 10) {
        for (size_t i = 0; i < n; ++i) {
            x->blk[x->total++ & 63] = p[i];
            if ((x->total & 63) == 0) sha_block(x->h, x->blk);
        }
    }
    return 0;
}

/* the check's bytes as the file holds them; its size, or 0 for a type not verified */
static unsigned check_end(xcheck *x, unsigned char *o)
{
    if (x->type == 1) { uint32_t v = (uint32_t)x->crc32v; for (int i = 0; i < 4; ++i) o[i] = (unsigned char)(v >> (8 * i)); return 4; }
    if (x->type == 4) { uint64_t v = ~x->crc64v; for (int i = 0; i < 8; ++i) o[i] = (unsigned char)(v >> (8 * i)); return 8; }
    if (x->type == 10) {
        const uint64_t bits = x->total * 8;
        unsigned char pad[72];
        size_t pn = 64 - (size_t)(x->total & 63);
        if (pn < 9) pn += 64;
        memset(pad, 0, sizeof pad);
        pad[0] = 0x80;
        for (int i = 0; i < 8; ++i) pad[pn - 1 - i] = (unsigned char)(bits >> (8 * i));
        const uint64_t t = x->total;
        check_sink(x, pad, pn);
        x->total = t;
        for (int i = 0; i < 8; ++i) for (int j = 0; j < 4; ++j) o[4 * i + j] = (unsigned char)(x->h[i] >> (24 - 8 * j));
        return 32;
    }
    return 0;
}

/* ---- the walk ------------------------------------------------------------------------------------------------------- */

typedef struct xunit { uint64_t at, n, usize; unsigned props, delta, nf; xfilt f[MAXF]; } xunit;   /* delta: (version 2) its distance, or 0; nf, f: (version 3) its filters */

/* (versions 2 and 3) the check over a filtered block's bytes after its filters are undone */
typedef struct dcheck { xchain ch; xcheck *ck; } dcheck;
static int check_sink(void *user, const unsigned char *p, size_t n);
static int dcheck_sink(void *user, const unsigned char *p, size_t n)
{
    dcheck *x = user;
    const unsigned char *o;
    size_t m = chain_run(&x->ch, p, n, 0, &o);
    return check_sink(x->ck, o, m);
}
typedef struct xwalk { xunit *u; uint64_t n, cap, content_size; } xwalk;

static void xwalk_free(xwalk *w) { free(w->u); memset(w, 0, sizeof *w); }

/* LZMA2 data at `at` with dictionary props: its length and decoded size (out: its bytes as they come, or NULL) */
typedef int (*sink_fn)(void *user, const unsigned char *p, size_t n);
static int lzma2_inflate(const vg_reader *c, uint64_t at, uint64_t limit, unsigned props, unsigned char *in, unsigned char *out,
                         sink_fn sink, void *user, uint64_t *used, uint64_t *usize)
{
    const uint32_t dict = dict_of(props);
    if (dict > (1u << 30)) return -1;          /* (a dictionary of over 1 GiB is not one read) */
    lz2dec *z = lz2dec_new(dict);
    if (!z) return -1;
    uint64_t pos = at, end = limit;
    size_t ip = 0, il = 0;
    int rc = -1;
    for (;;) {
        if (ip == il && pos < end) {
            size_t k = end - pos < BUFN ? (size_t)(end - pos) : BUFN;
            if (rd(c, pos, in, k) != VG_OK) break;
            ip = 0; il = k;
            pos += k;
        }
        size_t sn = il - ip, made = BUFN;
        const int r = lz2dec_run(z, in + ip, &sn, out, &made);
        ip += sn;
        if (made && sink && sink(user, out, made) != 0) break;
        if (r == LZ2_END) { *used = lz2dec_in(z); *usize = lz2dec_out(z); rc = 0; break; }
        if (r != LZ2_MORE) break;
        if (ip == il && pos >= end && made == 0 && sn == 0) break;
        if (lz2dec_out(z) > (1ull << 46)) break;
    }
    lz2dec_free(z);
    return rc;
}

static int stream_head_ok(const unsigned char *h) { return memcmp(h, XZ_MAGIC, 6) == 0 && h[6] == 0 && !(h[7] & 0xf0) && crc32(0, h + 6, 2) == rd32(h + 8); }

/* the file's blocks; *end_at: where the last stream (and its padding) ends. -1 with err set: refused. */
static int walk(const vg_reader *c, xwalk *w, int ver, char *err, size_t errlen)
{
    memset(w, 0, sizeof *w);
    const int delta_ok = ver >= 2;
    unsigned char *in = malloc(BUFN), *out = malloc(BUFN), h[1024];
    if (!in || !out) { free(in); free(out); seterr(err, errlen, "xz: out of memory"); return VG_ERR; }
    uint64_t pos = 0, total = 0;
    int rc = VG_OK, streams = 0;
    while (pos < c->size && rc == VG_OK) {
        if (c->size - pos < 24 || rd(c, pos, h, 12) != VG_OK || !stream_head_ok(h)) {
            if (!streams) { seterr(err, errlen, "xz: not an xz stream"); rc = VG_ERR; }
            break;
        }
        unsigned csize = CHECK_SIZE[h[7] & 15];
        unsigned char h0[12];
        memcpy(h0, h, 12);
        uint64_t p = pos + 12, first_unit = w->n;
        int ok = 1;
        for (;;) {
            unsigned char b;
            if (rd(c, p, &b, 1) != VG_OK) { ok = 0; break; }
            if (b == 0) break;   /* the index */
            size_t hs = ((size_t)b + 1) * 4;
            if (rd(c, p, h, hs) != VG_OK || crc32(0, h, (uInt)(hs - 4)) != rd32(h + hs - 4)) { ok = 0; break; }
            unsigned fl = h[1];
            size_t i = 2;
            uint64_t hc = 0, hu = 0, id, ps;
            if ((fl & 0x3c) || (fl & 3) > (ver >= 3 ? 3u : delta_ok ? 1u : 0u)) { ok = -1; break; }   /* (version 4: as 3) */   /* reserved bits, or more filters */
            if ((fl & 0x40) && xvli(h, hs - 4, &i, &hc)) { ok = 0; break; }
            if ((fl & 0x80) && xvli(h, hs - 4, &i, &hu)) { ok = 0; break; }
            unsigned delta = 0, nf = fl & 3;
            xfilt f[MAXF];
            for (unsigned k = 0; k < nf && ok == 1; ++k) {
                /* (version 2) delta first: its ID 0x03, one property byte (the distance less one); (version 3) up to
                 * three of delta and the branch converters (no properties, or a 4-byte start offset) */
                if (xvli(h, hs - 4, &i, &id) || xvli(h, hs - 4, &i, &ps) || ps > hs - 4 - i) { ok = 0; break; }
                if (id == XF_DELTA && ps == 1) { f[k].id = XF_DELTA; f[k].prop = (uint32_t)h[i++] + 1; }
                else if (ver >= 3 && bcj_kind((unsigned)id) && (ps == 0 || ps == 4)) {
                    f[k].id = (unsigned)id;
                    f[k].prop = ps ? rd32(h + i) : 0;
                    i += ps;
                    if (f[k].prop % vgbcj_align(bcj_kind((unsigned)id))) { ok = -1; break; }
                } else { ok = -1; break; }
            }
            if (ok != 1) break;
            if (nf == 1 && f[0].id == XF_DELTA && ver == 2) delta = f[0].prop;
            else if (nf && ver < 3) { ok = -1; break; }
            if (xvli(h, hs - 4, &i, &id) || xvli(h, hs - 4, &i, &ps)) { ok = 0; break; }
            if (id != 0x21 || ps != 1 || i >= hs - 4 || h[i] > 40) { ok = -1; break; }
            unsigned props = h[i++];
            for (; i < hs - 4; ++i) if (h[i]) { ok = 0; break; }
            if (!ok) break;
            uint64_t dat = p + hs, used, usize;
            xcheck ck;
            check_start(&ck, h0[7] & 15);
            dcheck dk;
            memset(&dk, 0, sizeof dk);
            dk.ck = &ck;
            if (nf && chain_init(&dk.ch, f, nf, 0) != 0) { ok = 0; break; }
            int bad = lzma2_inflate(c, dat, c->size, props, in, out, nf ? dcheck_sink : check_sink, nf ? (void *)&dk : (void *)&ck, &used, &usize) != 0 ||
                      ((fl & 0x40) && hc != used) || ((fl & 0x80) && hu != usize);
            if (!bad && nf) { const unsigned char *o; size_t m = chain_run(&dk.ch, NULL, 0, 1, &o); check_sink(&ck, o, m); }   /* what was kept back */
            chain_free(&dk.ch);
            if (bad) { ok = 0; break; }
            if (w->n == MAX_UNITS) { ok = 0; break; }
            if (w->n == w->cap) {
                uint64_t cap = w->cap ? w->cap * 2 : 64;
                xunit *q = realloc(w->u, (size_t)cap * sizeof *q);
                if (!q) { ok = 0; break; }
                w->u = q;
                w->cap = cap;
            }
            xunit *u = &w->u[w->n++];
            u->at = dat; u->n = used; u->usize = usize; u->props = props; u->delta = delta; u->nf = ver >= 3 ? nf : 0;
            if (ver >= 3) memcpy(u->f, f, sizeof f);
            total += usize;
            p = dat + used;
            p += (4 - (used & 3)) & 3;
            {
                /* the block's check, verified when it is one of xz's three */
                unsigned char want[32], have[32];
                const unsigned cn = check_end(&ck, want);
                if (cn && (cn != csize || rd(c, p, have, cn) != VG_OK || memcmp(want, have, cn) != 0)) { ok = -2; break; }
            }
            p += csize;
            if (p > c->size) { ok = 0; break; }
        }
        if (ok == -1) { seterr(err, errlen, ver >= 3 ? "xz: a block whose filters are not up to three of delta and the branch converters, then LZMA2" : delta_ok ? "xz: a block whose filters are neither LZMA2 alone nor delta and LZMA2" : "xz: a block whose filters are not LZMA2 alone"); rc = VG_ERR; break; }
        if (ok == -2) { seterr(err, errlen, "xz: a block's check differs (damaged)"); rc = VG_ERR; break; }
        if (ok == 1) {
            /* the index (its indicator byte is at p), then the footer: the footer's backward size is the index's */
            ok = 0;
            uint64_t bound = (w->n - first_unit) * 18 + 24;
            for (uint64_t is = 8; is <= bound && p + is + 12 <= c->size; is += 4) {
                unsigned char ft[12];
                if (rd(c, p + is, ft, 12) != VG_OK) break;
                if (ft[10] == 'Y' && ft[11] == 'Z' && crc32(0, ft + 4, 6) == rd32(ft) && ((uint64_t)rd32(ft + 4) + 1) * 4 == is &&
                    ft[8] == h0[6] && ft[9] == h0[7]) {
                    p += is + 12;
                    ok = 1;
                    break;
                }
            }
        }
        if (!ok) {
            if (!streams) { seterr(err, errlen, "xz: its first stream does not read"); rc = VG_ERR; }
            break;
        }
        ++streams;
        /* stream padding before another stream */
        uint64_t z = p;
        unsigned char zb[4];
        while (z + 4 <= c->size && rd(c, z, zb, 4) == VG_OK && rd32(zb) == 0) z += 4;
        if (z < c->size && z + 12 <= c->size && rd(c, z, h, 12) == VG_OK && stream_head_ok(h)) pos = z; else pos = c->size;
    }
    free(in);
    free(out);
    if (rc != VG_OK) { xwalk_free(w); return VG_ERR; }
    w->content_size = total;
    return VG_OK;
}

static int xz_recognise(const vg_reader *c)
{
    unsigned char h[12];
    return c->size >= 32 && c->read(c->ctx, 0, h, 12) == VG_OK && stream_head_ok(h);
}

static int xz_list_v(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen, int ver)
{
    if (!xz_recognise(c)) { seterr(err, errlen, "xz: not an xz file"); return VG_ERR; }
    xwalk w;
    if (walk(c, &w, ver, err, errlen) != VG_OK) return VG_ERR;
    vg_extent x = { 0, w.content_size };
    vg_member m = { "data", w.content_size, VG_FILE, VG_IN_CONTENT, NULL, w.content_size ? 1 : 0, &x };
    xwalk_free(&w);
    int r = fn(user, &m);
    if (r != VG_OK && r != VG_STOP) { seterr(err, errlen, "xz: listing stopped by its caller"); return VG_ERR; }
    return VG_OK;
}
static int xz_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return xz_list_v(c, fn, user, err, errlen, 1); }
static int xz_list2(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return xz_list_v(c, fn, user, err, errlen, 2); }
static int xz_list3(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return xz_list_v(c, fn, user, err, errlen, 3); }
static int xz_list4(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return xz_list_v(c, fn, user, err, errlen, 4); }

/* ---- the encoder of one unit ---------------------------------------------------------------------------------------- */

static xz545_lzma2 *preset_encoder(unsigned preset)
{
    return xz545_lzma2_new((preset & 15) | (preset & 16 ? XZ545_EXTREME : 0));
}

/* (version 4) a preset with the block's dictionary (its properties byte) and lc lp pb (an LZMA props byte) */
static xz545_lzma2 *preset_encoder4(unsigned preset, unsigned props, unsigned lclppb)
{
    if (lclppb >= 9 * 5 * 5) return NULL;
    return xz545_lzma2_new2((preset & 15) | (preset & 16 ? XZ545_EXTREME : 0), dict_of(props), (int)(lclppb % 9), (int)(lclppb / 9 % 5), (int)(lclppb / 45));
}

/* (version 4) every preset, xz's default first, normal then extreme */
static int presets_all(unsigned *out)
{
    static const unsigned ORDER[10] = { 6, 9, 5, 7, 8, 4, 3, 2, 1, 0 };
    int n = 0;
    for (int i = 0; i < 10; ++i) { out[n++] = ORDER[i]; out[n++] = ORDER[i] | 16; }
    return n;
}

/* (version 4) the props byte (lc, lp, pb) of the first LZMA chunk of the LZMA2 data at [at, at + n) that has one; 3, 0,
 * 2 (93) when none does (every chunk stored) */
static unsigned lzma2_lclppb(const vg_reader *c, uint64_t at, uint64_t n)
{
    uint64_t p = 0;
    unsigned char h[6];
    while (p < n) {
        if (rd(c, at + p, h, 1) != VG_OK || h[0] == 0) break;
        if (h[0] == 1 || h[0] == 2) {
            if (n - p < 3 || rd(c, at + p, h, 3) != VG_OK) break;
            p += 3 + ((uint64_t)h[1] << 8 | h[2]) + 1;
            continue;
        }
        if (h[0] < 0x80 || n - p < 5 || rd(c, at + p, h, 6 <= n - p ? 6 : 5) != VG_OK) break;
        if (((h[0] >> 5) & 3) >= 2) return n - p >= 6 && h[5] < 225 ? h[5] : 93;
        p += 5 + ((uint64_t)h[3] << 8 | h[4]) + 1;
    }
    return 93;
}

/* the presets whose dictionary is props's, xz's default first */
static int presets_for(unsigned props, unsigned *out)
{
    static const unsigned ORDER[10] = { 6, 9, 5, 7, 8, 4, 3, 2, 1, 0 };
    int n = 0;
    for (int i = 0; i < 10; ++i) {
        if (xz545_preset_dict(ORDER[i]) != dict_of(props)) continue;
        out[n++] = ORDER[i];
        out[n++] = ORDER[i] | 16;
    }
    return n;
}

/* ---- the index ------------------------------------------------------------------------------------------------------ */

typedef struct ux {
    uint64_t gap, at, n, usize, content_at, gap_rec, raw_rec, crc_first;
    unsigned made, preset, props, delta, nf, lclppb;   /* lclppb: (version 4) its LZMA props byte */
    xfilt f[MAXF];            /* (version 3) its filters (a version 2 delta block: one, the delta) */
} ux;
typedef struct xindex {
    int v2;                   /* (version 2) the record ends VGXZREC2: each unit names its delta distance */
    int v3;                   /* (version 3) the record ends VGXZREC3: each unit names its filters */
    int v4;                   /* (version 4) the record ends VGXZREC4: version 3's fields and each unit's lc lp pb */
    uint64_t container_size, content_size, index_at, index_n, n, last_gap, last_gap_at, last_gap_rec;
    ux *u;
    uint32_t *crc;
    uint64_t ncrc;
} xindex;

typedef struct vbuf { unsigned char *p; size_t n, cap; int oom; } vbuf;
static void vb_put(vbuf *b, const void *d, size_t n)
{
    if (b->oom || !n) return;
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap : 4096;
        while (c < b->n + n) c *= 2;
        unsigned char *q = realloc(b->p, c);
        if (!q) { b->oom = 1; return; }
        b->p = q;
        b->cap = c;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
static void vb_v(vbuf *b, uint64_t v)
{
    unsigned char t[10];
    size_t n = 0;
    do { t[n] = (unsigned char)(v & 0x7f); v >>= 7; if (v) t[n] |= 0x80; n++; } while (v);
    vb_put(b, t, n);
}

static int iv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (*i >= n) return -1;
        unsigned b = p[(*i)++];
        if (s == 63 && (b & 0x7e)) return -1;
        *v |= (uint64_t)(b & 0x7f) << s;
        if (!(b & 0x80)) return 0;
    }
    return -1;
}

static int addto(uint64_t *v, uint64_t d, uint64_t lim) { if (*v > lim || d > lim - *v) return -1; *v += d; return 0; }

static void put_index(vbuf *b, const ux *u, uint64_t n, const uint32_t *crc, uint64_t last_gap, uint64_t container_size,
                      uint64_t content_size, uint64_t index_at, int v4)
{
    size_t start = b->n;
    int v2 = 0, v3 = v4;
    for (uint64_t i = 0; i < n; ++i) {
        if (u[i].delta || (u[i].nf == 1 && u[i].f[0].id == XF_DELTA)) v2 = 1;
        else if (u[i].nf) v3 = 1;
    }
    if (v3) v2 = 0;   /* (a version 3 or 4 record names every unit's filters, its delta blocks' too) */
    if (v4) v3 = 1;
    vb_v(b, n);
    for (uint64_t i = 0; i < n; ++i) {
        vb_v(b, u[i].gap); vb_v(b, u[i].n); vb_v(b, u[i].usize); vb_v(b, u[i].made); vb_v(b, u[i].preset); vb_v(b, u[i].props);
        if (v4) vb_v(b, u[i].lclppb);
        if (v2) vb_v(b, u[i].delta ? u[i].delta : u[i].nf == 1 && u[i].f[0].id == XF_DELTA ? u[i].f[0].prop : 0);
        if (v3) { vb_v(b, u[i].nf); for (unsigned k = 0; k < u[i].nf; ++k) { vb_v(b, u[i].f[k].id); vb_v(b, u[i].f[k].prop); } }
        if (u[i].made) for (uint64_t k = 0; k < (u[i].n + SEG - 1) / SEG; ++k) vb_v(b, crc[u[i].crc_first + k]);
    }
    vb_v(b, last_gap);
    unsigned char t[TRAILER];
    memcpy(t, v4 ? MAGIC4 : v3 ? MAGIC3 : v2 ? MAGIC2 : MAGIC, 8);
    wr64(t + 8, container_size); wr64(t + 16, content_size); wr64(t + 24, index_at); wr64(t + 32, b->n - start);
    vb_put(b, t, TRAILER);
}

static int read_trailer(const vg_reader *record, xindex *x, char *err, size_t errlen)
{
    unsigned char t[TRAILER];
    memset(x, 0, sizeof *x);
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK ||
        (memcmp(t, MAGIC, 8) != 0 && memcmp(t, MAGIC2, 8) != 0 && memcmp(t, MAGIC3, 8) != 0 && memcmp(t, MAGIC4, 8) != 0)) {
        seterr(err, errlen, "xz: the record is not an XZ 1 record"); return VG_ERR;
    }
    x->v2 = t[7] == '2';
    x->v3 = t[7] == '3' || t[7] == '4';
    x->v4 = t[7] == '4';
    x->container_size = rd64(t + 8); x->content_size = rd64(t + 16); x->index_at = rd64(t + 24); x->index_n = rd64(t + 32);
    if (x->index_at > record->size - TRAILER || x->index_n != record->size - TRAILER - x->index_at) {
        seterr(err, errlen, "xz: the record's index does not fit it"); return VG_ERR;
    }
    return VG_OK;
}

static void free_index(xindex *x) { free(x->u); free(x->crc); x->u = NULL; x->crc = NULL; }

static int load_index(const vg_reader *record, uint64_t content_size, xindex *x, char *err, size_t errlen)
{
    if (read_trailer(record, x, err, errlen) != VG_OK) return VG_ERR;
    if (x->content_size != content_size) { seterr(err, errlen, "xz: the content is not the size its record says"); return VG_ERR; }
    unsigned char *p = malloc(x->index_n ? (size_t)x->index_n : 1);
    if (!p || rd(record, x->index_at, p, (size_t)x->index_n) != VG_OK) { free(p); seterr(err, errlen, "xz: the record's index does not read"); return VG_ERR; }
    size_t i = 0, n = (size_t)x->index_n;
    uint64_t nu;
    int bad = iv(p, n, &i, &nu) || nu > n / 6 || nu > MAX_UNITS;
    if (!bad) {
        x->u = calloc(nu ? (size_t)nu : 1, sizeof *x->u);
        x->crc = calloc(n + 1, sizeof *x->crc);
        if (!x->u || !x->crc) { free(p); seterr(err, errlen, "xz: out of memory"); return VG_ERR; }
        x->n = nu;
    }
    uint64_t at = 0, cat = 0, rat = 0, nc = 0;
    for (uint64_t k = 0; !bad && k < nu; ++k) {
        ux *u = &x->u[k];
        uint64_t made, preset, props;
        if (iv(p, n, &i, &u->gap) || iv(p, n, &i, &u->n) || iv(p, n, &i, &u->usize) || iv(p, n, &i, &made) || iv(p, n, &i, &preset) ||
            iv(p, n, &i, &props) || made > 1 || preset > 31 || (preset & 15) > 9 || props > 40 || u->n == 0) { bad = 1; break; }
        u->made = (unsigned)made; u->preset = (unsigned)preset; u->props = (unsigned)props;
        if (x->v4) {
            uint64_t lpb;
            if (iv(p, n, &i, &lpb) || lpb >= 225 || lpb % 9 + lpb / 9 % 5 > 4 || !made) { bad = 1; break; }
            u->lclppb = (unsigned)lpb;
        }
        if (x->v2) {
            uint64_t d;
            if (iv(p, n, &i, &d) || d > 256) { bad = 1; break; }
            u->delta = (unsigned)d;
            if (d) { u->nf = 1; u->f[0].id = XF_DELTA; u->f[0].prop = (uint32_t)d; }
        }
        if (x->v3) {
            uint64_t nf;
            if (iv(p, n, &i, &nf) || nf > MAXF) { bad = 1; break; }
            u->nf = (unsigned)nf;
            for (unsigned j = 0; j < u->nf && !bad; ++j) {
                uint64_t id, pr;
                if (iv(p, n, &i, &id) || iv(p, n, &i, &pr) || pr > 0xFFFFFFFFu) { bad = 1; break; }
                if (id == XF_DELTA ? (pr < 1 || pr > 256) : (!bcj_kind((unsigned)id) || pr % vgbcj_align(bcj_kind((unsigned)id)))) { bad = 1; break; }
                u->f[j].id = (unsigned)id; u->f[j].prop = (uint32_t)pr;
            }
            if (bad) break;
        }
        u->gap_rec = rat;
        if (addto(&rat, u->gap, x->index_at) || addto(&at, u->gap, x->container_size)) { bad = 1; break; }
        u->at = at;
        u->content_at = cat;
        if (addto(&at, u->n, x->container_size) || addto(&cat, u->usize, x->content_size)) { bad = 1; break; }
        if (!made) { u->raw_rec = rat; if (addto(&rat, u->n, x->index_at)) bad = 1; continue; }
        uint64_t segs = (u->n + SEG - 1) / SEG;
        if (segs > n - nc) { bad = 1; break; }
        u->crc_first = nc;
        for (uint64_t s = 0; s < segs; ++s) {
            uint64_t v;
            if (iv(p, n, &i, &v) || v > 0xffffffffu) { bad = 1; break; }
            x->crc[nc++] = (uint32_t)v;
        }
    }
    if (!bad && iv(p, n, &i, &x->last_gap)) bad = 1;
    free(p);
    if (!bad) {
        x->ncrc = nc;
        x->last_gap_at = at;
        x->last_gap_rec = rat;
        if (i != n || cat != x->content_size || addto(&rat, x->last_gap, x->index_at) || rat != x->index_at ||
            addto(&at, x->last_gap, x->container_size) || at != x->container_size) bad = 1;
    }
    if (bad) { seterr(err, errlen, "xz: the record's index is not consistent"); return VG_ERR; }
    return VG_OK;
}

/* ---- the encoder ---------------------------------------------------------------------------------------------------- */

typedef struct xenc {
    xindex x;
    const vg_reader *content, *record;
    xz545_lzma2 *z;
    const unsigned char *zin;     /* the content z has not taken yet */
    size_t zinn;
    uint64_t unit;            /* the unit z makes (UINT64_MAX: none) */
    uint64_t cpos, opos;      /* content given to it, data it has made */
    unsigned char *in, *seg;  /* seg: the verified segment [seg_at, seg_at + seg_n) of the unit's data */
    xchain ch;                /* (versions 2 and 3) the unit's filters over its content, from its start */
    uint64_t seg_at, seg_n;
    int seg_ok;
} xenc;

static void xenc_free(xenc *e)
{
    if (!e) return;
    xz545_lzma2_free(e->z);
    free_index(&e->x);
    free(e->in);
    free(e->seg);
    chain_free(&e->ch);
    free(e);
}

static xenc *xenc_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    xenc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "xz: out of memory"); return NULL; }
    e->content = content;
    e->record = record;
    e->unit = UINT64_MAX;
    if (load_index(record, content->size, &e->x, err, errlen) != VG_OK) { xenc_free(e); return NULL; }
    e->in = malloc(BUFN);
    e->seg = malloc(SEG);
    if (!e->in || !e->seg) { xenc_free(e); seterr(err, errlen, "xz: out of memory"); return NULL; }
    return e;
}

/* the next segment of unit k's data into e->seg (from its start when needed) */
static int next_seg(xenc *e, uint64_t k, uint64_t want_at, char *err, size_t errlen)
{
    const ux *u = &e->x.u[k];
    if (e->unit != k || want_at < e->seg_at) {
        xz545_lzma2_free(e->z);
        e->unit = UINT64_MAX;
        e->zinn = 0;
        if (!(e->z = e->x.v4 ? preset_encoder4(u->preset, u->props, u->lclppb) : preset_encoder(u->preset))) { seterr(err, errlen, "xz: the encoder does not start (out of memory, or settings it refuses)"); return VG_ERR; }
        e->unit = k;
        e->cpos = e->opos = 0;
        chain_free(&e->ch);
        if (u->nf && chain_init(&e->ch, u->f, u->nf, 1) != 0) { e->unit = UINT64_MAX; seterr(err, errlen, "xz: out of memory"); return VG_ERR; }
        e->seg_at = 0;
        e->seg_n = 0;
        e->seg_ok = 0;
    }
    while (!(e->seg_ok && want_at >= e->seg_at && want_at < e->seg_at + e->seg_n)) {
        /* make the segment after the current one */
        uint64_t s_at = e->seg_ok ? e->seg_at + e->seg_n : 0;
        if (e->seg_ok == 0 && e->opos != 0) { seterr(err, errlen, "xz: encoder state lost"); return VG_ERR; }
        uint64_t s_n = u->n - s_at < SEG ? u->n - s_at : SEG;
        size_t got = 0;
        while (got < s_n) {
            if (e->zinn == 0 && e->cpos < u->usize) {
                size_t m = u->usize - e->cpos < BUFN ? (size_t)(u->usize - e->cpos) : BUFN;
                if (rd(e->content, u->content_at + e->cpos, e->in, m) != VG_OK) { seterr(err, errlen, "xz: the content does not read"); return VG_ERR; }
                e->cpos += m;
                if (u->nf) e->zinn = chain_run(&e->ch, e->in, m, e->cpos == u->usize, &e->zin);
                else { e->zin = e->in; e->zinn = m; }
            }
            size_t took = e->zinn, made = (size_t)(s_n - got);
            const int r = xz545_lzma2_code(e->z, e->zin, &took, e->seg + got, &made, e->cpos == u->usize);
            e->zin += took; e->zinn -= took;
            got += made;
            if (r == 1) break;
            if (r < 0) { seterr(err, errlen, "xz: the encoder failed making unit %llu (out of memory)", (unsigned long long)k); e->unit = UINT64_MAX; return VG_ERR; }
        }
        uint64_t idx = s_at / SEG;
        if (got != s_n || (uint32_t)crc32(0, e->seg, (uInt)got) != e->x.crc[u->crc_first + idx]) {
            seterr(err, errlen, "xz: unit %llu's data is not made again", (unsigned long long)k);
            e->unit = UINT64_MAX;
            return VG_ERR;
        }
        e->opos += got;
        e->seg_at = s_at;
        e->seg_n = got;
        e->seg_ok = 1;
    }
    return VG_OK;
}

static int xenc_read(xenc *e, uint64_t at, unsigned char *o, size_t n, char *err, size_t errlen)
{
    xindex *x = &e->x;
    if (at > x->container_size || n > x->container_size - at) { seterr(err, errlen, "xz: a read past the file's end"); return VG_ERR; }
    while (n) {
        size_t k;
        if (at >= x->last_gap_at) {
            k = n;
            if (rd(e->record, x->last_gap_rec + (at - x->last_gap_at), o, k) != VG_OK) { seterr(err, errlen, "xz: the record does not read"); return VG_ERR; }
        } else {
            uint64_t a = 0, b = x->n;
            while (b - a > 1) { uint64_t m = (a + b) / 2; if (x->u[m].at - x->u[m].gap <= at) a = m; else b = m; }
            const ux *u = &x->u[a];
            uint64_t g_at = u->at - u->gap;
            if (at < u->at) {
                k = u->at - at < n ? (size_t)(u->at - at) : n;
                if (rd(e->record, u->gap_rec + (at - g_at), o, k) != VG_OK) { seterr(err, errlen, "xz: the record does not read"); return VG_ERR; }
            } else {
                uint64_t off = at - u->at;
                k = u->n - off < n ? (size_t)(u->n - off) : n;
                if (!u->made) { if (rd(e->record, u->raw_rec + off, o, k) != VG_OK) { seterr(err, errlen, "xz: the record does not read"); return VG_ERR; } }
                else {
                    if (next_seg(e, a, off, err, errlen) != VG_OK) return VG_ERR;
                    uint64_t s_off = off - e->seg_at;
                    if (k > e->seg_n - s_off) k = (size_t)(e->seg_n - s_off);
                    memcpy(o, e->seg + s_off, k);
                }
            }
        }
        o += k;
        at += k;
        n -= k;
    }
    return VG_OK;
}

/* ---- decode --------------------------------------------------------------------------------------------------------- */

typedef struct memspan { const unsigned char *p; uint64_t at; size_t n; } memspan;
static int memspan_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const memspan *m = ctx;
    memset(buf, 0, n);
    if (at + n <= m->at || at >= m->at + m->n) return VG_OK;
    uint64_t lo = at > m->at ? at : m->at, hi = at + n < m->at + m->n ? at + n : m->at + m->n;
    memcpy((unsigned char *)buf + (lo - at), m->p + (lo - m->at), (size_t)(hi - lo));
    return VG_OK;
}

/* one try: an encoder fed the unit's decoded bytes as they come, its output compared with the unit's data */
typedef struct trier {
    const vg_reader *c;
    vg_writer *content;       /* the first pass writes the content too */
    int werr;
    xz545_lzma2 *z;
    int ok;
    uint64_t at, n, opos;     /* the unit's data in the file; what the encoder has made */
    unsigned char *obuf, *cmp;
    vbuf *crcs;               /* the segment CRCs, as made */
    uLong scrc;
    uint64_t sfill;
    xchain *ch;               /* (versions 2 and 3) a filtered block: its filters undone before the content */
} trier;

static int trier_out(trier *t, size_t made)
{
    /* compare t->obuf[0, made) with the file at t->at + t->opos, and take the segment CRCs */
    if (t->opos + made > t->n) { t->ok = 0; return 0; }
    if (rd(t->c, t->at + t->opos, t->cmp, made) != VG_OK || memcmp(t->cmp, t->obuf, made) != 0) { t->ok = 0; return 0; }
    for (size_t i = 0; i < made;) {
        size_t m = SEG - t->sfill < made - i ? (size_t)(SEG - t->sfill) : made - i;
        t->scrc = crc32(t->scrc, t->obuf + i, (uInt)m);
        t->sfill += m;
        i += m;
        if (t->sfill == SEG) {
            uint32_t v = (uint32_t)t->scrc;
            vb_put(t->crcs, &v, sizeof v);
            t->scrc = crc32(0, NULL, 0);
            t->sfill = 0;
        }
    }
    t->opos += made;
    return 0;
}

static int trier_feed(trier *t, const unsigned char *p, size_t n, int finish)
{
    for (;;) {
        size_t took = n, made = BUFN;
        const int r = xz545_lzma2_code(t->z, p, &took, t->obuf, &made, finish);
        p += took; n -= took;
        if (made) trier_out(t, made);
        if (!t->ok) return 0;
        if (r == 1) return 0;
        if (r < 0) { t->ok = 0; return 0; }
        if (!finish && n == 0 && made < BUFN) return 0;
    }
}

static int trier_sink(void *user, const unsigned char *p, size_t n)
{
    trier *t = user;
    if (t->content && t->ch) {
        const unsigned char *o;
        size_t m = chain_run(t->ch, p, n, 0, &o);
        if (m && t->content->write(t->content->ctx, o, m) != VG_OK) { t->werr = 1; return -1; }
    } else if (t->content && t->content->write(t->content->ctx, p, n) != VG_OK) { t->werr = 1; return -1; }
    if (t->ok) trier_feed(t, p, n, 0);
    /* with no content to write, a try that failed need not inflate on */
    return !t->ok && !t->content ? -1 : 0;
}

static int xz_decode_v(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen, int ver)
{
    if (!xz_recognise(c)) { seterr(err, errlen, "xz: not an xz file"); return VG_ERR; }
    xwalk w;
    if (walk(c, &w, ver, err, errlen) != VG_OK) return VG_ERR;
    xchain dch;
    memset(&dch, 0, sizeof dch);
    int rc = VG_ERR;
    unsigned char *in = malloc(BUFN), *out = malloc(BUFN), *buf = malloc(BUFN);
    trier t;
    memset(&t, 0, sizeof t);
    t.obuf = malloc(BUFN);
    t.cmp = malloc(BUFN);
    ux *U = calloc(w.n ? (size_t)w.n : 1, sizeof *U);
    vbuf crcs = { 0 }, ix = { 0 };
    xindex back = { 0 };
    uint64_t rec_at = 0, cat = 0, pos = 0;
    if (!in || !out || !buf || !t.obuf || !t.cmp || !U) { seterr(err, errlen, "xz: out of memory"); goto done; }
    for (uint64_t i = 0; i < w.n; ++i) {
        const xunit *wu = &w.u[i];
        ux *u = &U[i];
        u->gap = wu->at - pos;
        u->at = wu->at; u->n = wu->n; u->usize = wu->usize; u->props = wu->props; u->delta = wu->delta; u->content_at = cat;
        u->nf = wu->nf; memcpy(u->f, wu->f, sizeof u->f);
        if (wu->delta) { u->nf = 1; u->f[0].id = XF_DELTA; u->f[0].prop = wu->delta; }
        u->gap_rec = rec_at;
        for (uint64_t p = pos; p < wu->at;) {
            size_t m = wu->at - p < BUFN ? (size_t)(wu->at - p) : BUFN;
            if (rd(c, p, buf, m) != VG_OK || record->write(record->ctx, buf, m) != VG_OK) { seterr(err, errlen, "xz: the record cannot be written"); goto done; }
            p += m;
        }
        rec_at += u->gap;
        unsigned cand[20];
        int nc = ver >= 4 ? presets_all(cand) : presets_for(wu->props, cand), found = 0;
        if (ver >= 4) u->lclppb = lzma2_lclppb(c, wu->at, wu->n);
        size_t crc_start = crcs.n;
        for (int ci = -1; ci < nc && !found; ++ci) {
            /* ci -1: the pass that writes the content, with the first preset's try riding along */
            int pc = ci < 0 ? 0 : ci;
            if (ci == 0) continue;   /* (it rode along the first pass) */
            t.c = c; t.content = ci < 0 ? content : NULL; t.werr = 0; t.at = wu->at; t.n = wu->n; t.opos = 0; t.crcs = &crcs;
            t.scrc = crc32(0, NULL, 0); t.sfill = 0;
            t.ch = NULL;
            chain_free(&dch);
            if (ci < 0 && u->nf) {
                if (chain_init(&dch, u->f, u->nf, 0) != 0) { seterr(err, errlen, "xz: out of memory"); goto done; }
                t.ch = &dch;
            }
            crcs.n = crc_start;
            t.z = nc > 0 ? (ver >= 4 ? preset_encoder4(cand[pc], wu->props, u->lclppb) : preset_encoder(cand[pc])) : NULL;
            t.ok = t.z != NULL;
            uint64_t used, usize;
            int r = lzma2_inflate(c, wu->at, wu->at + wu->n, wu->props, in, out, trier_sink, &t, &used, &usize);
            if (t.werr) { xz545_lzma2_free(t.z); seterr(err, errlen, "xz: the content cannot be written"); goto done; }
            if (ci < 0 && (r != 0 || used != wu->n || usize != wu->usize)) { xz545_lzma2_free(t.z); seterr(err, errlen, "xz: block %llu does not inflate again as it did", (unsigned long long)i); goto done; }
            if (ci < 0 && t.ch) {   /* what the filters kept back, at the block's end */
                const unsigned char *o;
                size_t m = chain_run(t.ch, NULL, 0, 1, &o);
                if (m && content->write(content->ctx, o, m) != VG_OK) { xz545_lzma2_free(t.z); seterr(err, errlen, "xz: the content cannot be written"); goto done; }
            }
            if (t.ok && r == 0) trier_feed(&t, NULL, 0, 1);
            xz545_lzma2_free(t.z);
            t.z = NULL;
            if (t.ok && r == 0 && t.opos == wu->n) {
                if (t.sfill) { uint32_t v = (uint32_t)t.scrc; vb_put(&crcs, &v, sizeof v); }
                found = 1;
                u->made = 1;
                u->preset = cand[pc];
            }
        }
        if (!found && ver >= 4) {
            seterr(err, errlen, "xz: block %llu's LZMA2 data is made by no setting here (version 4 keeps no block as it is)", (unsigned long long)i);
            goto done;
        }
        if (!found) {
            crcs.n = crc_start;
            u->raw_rec = rec_at;
            for (uint64_t p = 0; p < wu->n;) {
                size_t m = wu->n - p < BUFN ? (size_t)(wu->n - p) : BUFN;
                if (rd(c, wu->at + p, buf, m) != VG_OK || record->write(record->ctx, buf, m) != VG_OK) { seterr(err, errlen, "xz: the record cannot be written"); goto done; }
                p += m;
            }
            rec_at += wu->n;
        }
        u->crc_first = crc_start / sizeof(uint32_t);
        cat += wu->usize;
        pos = wu->at + wu->n;
    }
    uint64_t last_gap = c->size - pos, last_rec = rec_at;
    for (uint64_t p = pos; p < c->size;) {
        size_t m = c->size - p < BUFN ? (size_t)(c->size - p) : BUFN;
        if (rd(c, p, buf, m) != VG_OK || record->write(record->ctx, buf, m) != VG_OK) { seterr(err, errlen, "xz: the record cannot be written"); goto done; }
        p += m;
    }
    rec_at += last_gap;
    if (crcs.oom) { seterr(err, errlen, "xz: out of memory"); goto done; }
    put_index(&ix, U, w.n, (const uint32_t *)crcs.p, last_gap, c->size, w.content_size, rec_at, ver >= 4);
    if (ix.oom) { seterr(err, errlen, "xz: out of memory"); goto done; }
    if (record->write(record->ctx, ix.p, ix.n) != VG_OK) { seterr(err, errlen, "xz: the record cannot be written"); goto done; }
    {
        memspan ms = { ix.p, rec_at, ix.n };
        vg_reader back_r = { &ms, rec_at + ix.n, memspan_read };
        if (load_index(&back_r, w.content_size, &back, err, errlen) != VG_OK) goto done;
        int same = back.n == w.n && back.last_gap_at == pos && back.last_gap_rec == last_rec;
        for (uint64_t i = 0; same && i < w.n; ++i)
            same = back.u[i].at == U[i].at && back.u[i].content_at == U[i].content_at && back.u[i].gap_rec == U[i].gap_rec &&
                   back.u[i].made == U[i].made && (U[i].made || back.u[i].raw_rec == U[i].raw_rec) && back.u[i].nf == U[i].nf &&
                   back.u[i].lclppb == (ver >= 4 ? U[i].lclppb : 0) &&
                   memcmp(back.u[i].f, U[i].f, U[i].nf * sizeof U[i].f[0]) == 0;
        if (!same) { seterr(err, errlen, "xz: the record's index does not read back as written"); goto done; }
    }
    rc = VG_OK;
done:
    free(in);
    free(out);
    free(buf);
    free(t.obuf);
    free(t.cmp);
    chain_free(&dch);
    free(U);
    free(crcs.p);
    free(ix.p);
    free_index(&back);
    xwalk_free(&w);
    return rc;
}

static int xz_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return xz_decode_v(c, content, record, err, errlen, 1); }
static int xz_decode2(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return xz_decode_v(c, content, record, err, errlen, 2); }
static int xz_decode3(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return xz_decode_v(c, content, record, err, errlen, 3); }
static int xz_decode4(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return xz_decode_v(c, content, record, err, errlen, 4); }

static uint64_t xz_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    xindex x;
    if (read_trailer(record, &x, err, errlen) != VG_OK) return UINT64_MAX;
    if (x.v4) { seterr(err, errlen, "xz: a version 4 record (versions 1 to 3 do not close it)"); return UINT64_MAX; }
    if (x.content_size != content->size) { seterr(err, errlen, "xz: the content is not the size its record says"); return UINT64_MAX; }
    return x.container_size;
}

static void *xz_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    xenc *e = xenc_open(content, record, err, errlen);
    if (e && e->x.v4) { xenc_free(e); seterr(err, errlen, "xz: a version 4 record (versions 1 to 3 do not close it)"); return NULL; }
    return e;
}

static int xz_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    return xenc_read(h, at, buf, n, err, errlen);
}

static void xz_encoder_close(void *h) { xenc_free(h); }

/* (version 4) a version 4 record only (every unit made) */
static uint64_t xz_encoded_size4(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    xindex x;
    if (read_trailer(record, &x, err, errlen) != VG_OK) return UINT64_MAX;
    if (!x.v4) { seterr(err, errlen, "xz: not a version 4 record"); return UINT64_MAX; }
    if (x.content_size != content->size) { seterr(err, errlen, "xz: the content is not the size its record says"); return UINT64_MAX; }
    return x.container_size;
}

static void *xz_encoder_open4(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    xenc *e = xenc_open(content, record, err, errlen);
    if (e && !e->x.v4) { xenc_free(e); seterr(err, errlen, "xz: not a version 4 record"); return NULL; }
    return e;
}

/* record_kept (vgplugin.h): a version 4 record keeps nothing (every unit is made; the rest is layout and settings) */
static uint64_t xz_record_kept4(const vg_reader *record)
{
    xindex x;
    char e[8];
    if (read_trailer(record, &x, e, sizeof e) != VG_OK || !x.v4) return UINT64_MAX;
    int ok = load_index(record, x.content_size, &x, e, sizeof e) == VG_OK;
    uint64_t kept = 0;
    for (uint64_t i = 0; ok && i < x.n; ++i) if (!x.u[i].made) kept += x.u[i].n;
    free_index(&x);
    return ok ? kept : UINT64_MAX;
}

const vg_plugin vg_plugin_xz = {
    VG_PLUGIN_ABI, "XZ", 1,
    "xz file (LZMA2 blocks): its decoded bytes as one file; each block made again by liblzma 5.4.5 at an xz preset, "
    "else kept as it is",
    xz_recognise, xz_list, xz_decode, xz_encoded_size, xz_encoder_open, xz_encode, xz_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};

const vg_plugin vg_plugin_xz2 = {
    VG_PLUGIN_ABI, "XZ", 2,
    "xz file (LZMA2 blocks, or delta then LZMA2): its decoded bytes as one file; each block made again by liblzma 5.4.5 "
    "at an xz preset (the delta filter done again first), else kept as it is",
    xz_recognise, xz_list2, xz_decode2, xz_encoded_size, xz_encoder_open, xz_encode, xz_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};

const vg_plugin vg_plugin_xz3 = {
    VG_PLUGIN_ABI, "XZ", 3,
    "xz file (LZMA2 blocks after up to three of delta and the branch converters: x86, PowerPC, IA-64, ARM, ARM-Thumb, "
    "SPARC, ARM64): its decoded bytes as one file; each block made again by liblzma 5.4.5 at an xz preset (its filters "
    "done again first), else kept as it is",
    xz_recognise, xz_list3, xz_decode3, xz_encoded_size, xz_encoder_open, xz_encode, xz_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};

const vg_plugin vg_plugin_xz4 = {
    VG_PLUGIN_ABI, "XZ", 4,
    "xz file (LZMA2 blocks after up to three of delta and the branch converters): its decoded bytes as one file; every "
    "block made again by liblzma 5.x (5.4.5's encoder) at an xz preset with the block's own dictionary and lc lp pb (its "
    "filters done again first); a block no setting makes refuses the file (no fallback)",
    xz_recognise, xz_list4, xz_decode4, xz_encoded_size4, xz_encoder_open4, xz_encode, xz_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = xz_record_kept4
};
